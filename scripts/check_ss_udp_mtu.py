#!/usr/bin/env python3
"""Linux root-only SS UDP regression in disposable network namespaces at MTU 1280.

Does not change host routes, firewall rules or existing interfaces. Compares the
bundled default with explicit fragmentation, UoT and a no-fragment negative control.
The SS destination is --private-address on lo of the disposable server namespace
(0.155.0 refuses loopback destinations); a Strict self-check runs first.
"""
import argparse
import base64
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import uuid

from check_shadowsocks_interop import Associate, wait_port
import private_target


def stop(process):
    try: os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError: pass
    try: process.wait(5)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL); process.wait()


def worker(directory, client, case, private):
    root = Path(directory); profile = json.loads((root/'profile.json').read_text())
    negative = case in ['explicit-false', 'previous-default']
    if case == 'explicit-false': profile['outbounds'][0]['udp_fragment'] = False
    if case == 'explicit-true': profile['outbounds'][0]['udp_fragment'] = True
    if case == 'uot': profile['outbounds'][0]['udp_over_tcp'] = {'enabled':True, 'version':2}
    path=root/(case+'.json');path.write_text(json.dumps(profile));path.chmod(0o600)
    rows=[]
    with (root/(case+'.log')).open('wb') as log:
        process=subprocess.Popen([client,'run','-c',str(path)],stdout=log,stderr=log)
        try:
            wait_port(28340,process)
            association=Associate(28340);association.udp.settimeout(.4 if negative else 3)
            try:
                if case=='self-check':
                    control=association.exchange(private,28230,b'control')==((private,28230),b'control')
                    association.udp.settimeout(1)
                    return {'case':case,'control':control,'refused':association.exchange('127.0.0.1',28233,b'loopback canary') is None}
                if negative:
                    reply=association.exchange(private,28230,b'control')
                    assert reply is not None and reply[1]==b'control', 'negative-control client cannot reach the echo'
                sizes=[1400,4096,8192] if negative else [0,1,64,512,1000,1180,1200,1400,4096,8192]*3
                for index,size in enumerate(sizes):
                    body=(bytes([index%251])+bytes(range(251)))*max(1,size);body=body[:size]
                    started=time.monotonic();reply=association.exchange(private,28230,body)
                    equal=reply is not None and reply[0]==(private,28230) and reply[1]==body
                    rows.append({'sample':index+1,'bytes':size,'delivered':equal,'elapsed_ms':round((time.monotonic()-started)*1000,2)})
            finally:association.close()
        finally:
            process.terminate()
            try:process.wait(5)
            except subprocess.TimeoutExpired:process.kill();process.wait()
    return {'case':case,'negative_control':negative,'passed':all(not r['delivered'] if negative else r['delivered'] for r in rows),'samples':rows}


def run(args):
    if sys.platform!='linux' or os.geteuid()!=0: raise RuntimeError('requires Linux root and iproute2')
    suffix=uuid.uuid4().hex[:7];names=['r121c'+suffix,'r121s'+suffix];links=['r121a'+suffix,'r121b'+suffix]
    if args.routed:
        names += ['r121r'+suffix, 'r121t'+suffix]
        links += ['r121d'+suffix, 'r121e'+suffix, 'r121f'+suffix, 'r121g'+suffix]
    created=[];processes=[];logs=[];results=[]
    def ip(*values):return subprocess.run(['ip',*values],check=True,capture_output=True,text=True,timeout=15)
    def launch(namespace, command, log):
        stream=log.open('wb');logs.append(stream)
        p=subprocess.Popen(['ip','netns','exec',namespace,*map(str,command)],stdout=stream,stderr=stream,start_new_session=True)
        processes.append(p);return p
    with tempfile.TemporaryDirectory(prefix='relay-mtu-') as directory:
        root=Path(directory);os.chmod(root,0o700)
        try:
            for name in names:ip('netns','add',name);created.append(name)
            for name in names:ip('-n',name,'link','set','lo','up')
            # Client-chosen SS destination: a private address on the server
            # namespace's lo, removed with the namespace. Host lo is untouched.
            ip('-n',names[1],'addr','add',args.private_address+'/32','dev','lo')
            route=ip('-n',names[1],'route','get',args.private_address).stdout
            if not route.startswith('local'):raise RuntimeError('private address is not local in the server namespace: '+route)
            def link(left, right, left_ns, right_ns, left_ip, right_ip, mtu):
                ip('link','add',left,'type','veth','peer','name',right)
                for device,namespace,address in [(left,left_ns,left_ip),(right,right_ns,right_ip)]:
                    ip('link','set',device,'netns',namespace)
                    ip('-n',namespace,'addr','add',address,'dev',device)
                    ip('-n',namespace,'link','set',device,'mtu',str(mtu),'up')
            if args.routed:
                # End hosts see MTU 1500; the transit routers expose a 1280 bottleneck.
                # Every run has a fresh per-namespace route/PMTU cache.
                link(*links[:2],names[0],names[2],'198.18.10.2/24','198.18.10.1/24',1500)
                link(*links[2:4],names[2],names[3],'198.18.20.1/24','198.18.20.2/24',1280)
                link(*links[4:],names[3],names[1],'198.18.30.1/24','198.18.30.2/24',1500)
                for namespace in names[2:]:
                    subprocess.run(['ip','netns','exec',namespace,'sysctl','-qw','net.ipv4.ip_forward=1'],check=True)
                for namespace,network,gateway in [(names[0],'default','198.18.10.1'),(names[1],'default','198.18.30.1'),(names[2],'198.18.30.0/24','198.18.20.2'),(names[3],'198.18.10.0/24','198.18.20.1')]:
                    ip('-n',namespace,'route','add',network,'via',gateway)
                server_ip='198.18.30.2'
            else:
                link(*links,names[0],names[1],'198.18.0.1/24','198.18.0.2/24',1280)
                server_ip='198.18.0.2'
            client_server_ip=server_ip
            if args.nat_entry:
                # DNAT happens only inside the disposable router namespace. The
                # wildcard entry must reply from its actual private destination.
                client_server_ip='198.18.20.2'
                for protocol in ['tcp','udp']:
                    subprocess.run(['ip','netns','exec',names[3],'iptables','-t','nat','-A','PREROUTING',
                        '-d',client_server_ip,'-p',protocol,'--dport','28228','-j','DNAT',
                        '--to-destination',server_ip+':28228'],check=True,capture_output=True)
                subprocess.run(['ip','netns','exec',names[3],'iptables','-t','nat','-A','PREROUTING',
                    '-d',client_server_ip,'-p','udp','--dport','28231','-j','DNAT',
                    '--to-destination',server_ip+':28231'],check=True,capture_output=True)
            secret=base64.b64encode(os.urandom(32)).decode()
            base={'tenant_id':'default','owner_id':'admin','protocol':'both','enabled':True,'meter_epoch':'mtu','connect_timeout_ms':3000,'idle_timeout_secs':30}
            rules=[{**base,'id':'entry','name':'MTU entry','listen':('0.0.0.0' if args.nat_entry else server_ip)+':28228','targets':[{'address':'127.0.0.1:28229','weight':1}]},
                   {**base,'id':'exit','name':'MTU SS exit','listen':'127.0.0.1:28229','targets':[],
                    'inbound_shadowsocks':{'method':'2022-blake3-aes-256-gcm','password':secret,'allow_private_destinations':True,'udp_over_tcp':True}}]
            if args.nat_entry:
                rules += [{**base,'id':'plain-entry','name':'NAT plain entry','listen':'0.0.0.0:28231','protocol':'udp',
                           'targets':[{'address':'127.0.0.1:28232','weight':1}]},
                          {**base,'id':'plain-exit','name':'NAT plain exit','listen':'127.0.0.1:28232','protocol':'udp',
                           'targets':[{'address':'127.0.0.1:28230','weight':1}]}]
            config=root/'relay.json';config.write_text(json.dumps({'api_version':1,'node_id':'mtu-fixture','revision':1,'rules':rules}));config.chmod(0o600)
            profile={'log':{'level':'warn'},'inbounds':[{'type':'socks','listen':'127.0.0.1','listen_port':28340}],
                     'outbounds':[{'type':'shadowsocks','tag':'test','server':client_server_ip,'server_port':28228,'method':'2022-blake3-aes-256-gcm','password':secret}],
                     'route':{'final':'test'}}
            (root/'profile.json').write_text(json.dumps(profile));(root/'profile.json').chmod(0o600)
            echo="import socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind((%r,28230))\nwhile True:\n b,p=s.recvfrom(65535);s.sendto(b,p)"
            launch(names[1],[sys.executable,'-c',echo%args.private_address],root/'echo.log')
            # The operator-configured plain-exit target stays on loopback.
            if args.nat_entry:launch(names[1],[sys.executable,'-c',echo%'127.0.0.1'],root/'echo-loopback.log')
            canary="import sys,time\nsys.path.insert(0,%r)\nfrom private_target import LoopbackCanary\nc=LoopbackCanary(28233);print('listening',flush=True);seen=0\nwhile True:\n time.sleep(.05)\n for a in c.arrivals[seen:]:print(a,flush=True)\n seen=len(c.arrivals)"%str(Path(__file__).resolve().parent)
            launch(names[1],[sys.executable,'-c',canary],root/'canary.log')
            relay=launch(names[1],[args.binary,'standalone','--config',config,'--database',root/'state.sqlite'],root/'relay.log')
            ready="import socket,time\nend=time.monotonic()+15\nwhile True:\n try:\n  s=socket.create_connection(('198.18.0.2',28228),timeout=.2);s.close();break\n except OSError:\n  if time.monotonic()>end:raise\n  time.sleep(.05)"
            ready=ready.replace('198.18.0.2',server_ip)
            subprocess.run(['ip','netns','exec',names[1],sys.executable,'-c',ready],check=True,capture_output=True,timeout=20)
            def probe(case,client):
                p=subprocess.Popen(['ip','netns','exec',names[0],sys.executable,str(Path(__file__).resolve()),'--worker',case,'--directory',str(root),'--client',str(client),'--private-address',args.private_address],stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
                try:
                    out,err=p.communicate(timeout=120)
                    if p.returncode:raise RuntimeError('MTU worker failed: '+err.decode())
                    return json.loads(out)
                finally:stop(p)
            # Strict self-check before any probe: the SS exit (allow-private)
            # delivers to the private echo but must refuse a loopback canary.
            for _ in range(100):
                if (root/'canary.log').read_text().startswith('listening'):break
                time.sleep(.05)
            else:raise RuntimeError('loopback canary did not start')
            checked=probe('self-check',args.client);time.sleep(.5)
            arrivals=(root/'canary.log').read_text().splitlines()[1:]
            self_check=[private_target.verdict('SS UDP datagram to 127.0.0.1:28233 in the server namespace',checked['control'],checked['refused'],arrivals)]
            private_target.require(self_check,args.binary)
            if args.nat_entry:
                # First application packet on this new DNAT listener is empty.
                plain="import json,socket\ns=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.setsockopt(socket.IPPROTO_IP,10,0);s.connect((%r,28231));rows=[]\nfor i,n in enumerate([0,1,64,512,1000,1180,1200,1400,4096,8192]*3):\n b=bytes([i])*n;s.send(b)\n try:r=s.recv(65535);ok=r==b\n except socket.timeout:ok=False\n rows.append({'bytes':n,'delivered':ok})\nprint(json.dumps({'case':'plain-native-DNAT','negative_control':False,'passed':all(r['delivered'] for r in rows),'samples':rows}))"%client_server_ip
                output=subprocess.check_output(['ip','netns','exec',names[0],sys.executable,'-c',plain],timeout=120,text=True)
                results.append(json.loads(output))
            cases=[('explicit-false',args.client),('default',args.client),('explicit-true',args.client),('uot',args.client)]
            if args.previous_client:cases.insert(0,('previous-default',args.previous_client))
            for case,client in cases:results.append(probe(case,client))
            assert relay.poll() is None, 'Relay exited during MTU probes'
        finally:
            for process in reversed(processes):stop(process)
            for log in logs:log.close()
            for name in reversed(created):subprocess.run(['ip','netns','del',name],capture_output=True,timeout=15)
            # Handles partial setup before a veth end was moved into a namespace.
            for link in links:subprocess.run(['ip','link','del',link],capture_output=True,timeout=15)
    present=subprocess.check_output(['ip','netns','list'],text=True)
    cleaned=all(name not in present for name in created)
    return {'completed':True,'private_address':args.private_address,'self_check':self_check,'mtu':1280,'routed_bottleneck':args.routed,'nat_entry':args.nat_entry,'topology':'four namespaces with 1500/1280/1500 links' if args.routed else 'two disposable namespaces; plain entry -> SS exit -> UDP echo','cases':results,'cleanup_passed':cleaned,'passed':cleaned and all(r['passed'] for r in results)}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--binary',type=Path);p.add_argument('--client',type=Path,required=True);p.add_argument('--previous-client',type=Path);p.add_argument('--output',type=Path);p.add_argument('--worker');p.add_argument('--directory');p.add_argument('--routed',action='store_true',help='Cold route cache, MTU 1500 endpoints and a 1280 transit bottleneck');p.add_argument('--nat-entry',action='store_true',help='With --routed: DNAT public endpoint to a wildcard private entry in disposable namespaces');private_target.add_argument(p);a=p.parse_args()
    if a.nat_entry and not a.routed:p.error('--nat-entry requires --routed')
    if a.worker:print(json.dumps(worker(a.directory,str(a.client),a.worker,a.private_address)))
    else:
        if not a.binary or not a.output:p.error('--binary and --output are required')
        a.binary=a.binary.resolve();a.client=a.client.resolve()
        result=run(a);a.output.write_text(json.dumps(result,indent=2)+'\n');print(json.dumps({'passed':result['passed'],'cases':[(c['case'],c['passed']) for c in result['cases']]}));raise SystemExit(0 if result['passed'] else 1)
