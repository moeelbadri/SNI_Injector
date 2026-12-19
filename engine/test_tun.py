"""Opt-in elevated Windows acceptance check against the saved CloakLink VPN profile.

Run from an administrator terminal: python engine/test_tun.py
Temporarily captures public traffic. Does not alter settings or the VPN server.
"""
import ctypes
from ctypes import wintypes
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import traceback
import urllib.request

from test_spike import birth, unused_port

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE = ROOT / ('.amp/in/artifacts/tun-spike-edges.json' if '--edges' in sys.argv else '.amp/in/artifacts/tun-spike.json')


def ps(code):
    return subprocess.check_output(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', "$ErrorActionPreference='Stop';" + code], text=True, timeout=30).strip()


def trace(connection):
    connection.request('GET', '/cdn-cgi/trace')
    response = connection.getresponse()
    body = response.read().decode()
    assert response.status == 200, (response.status, body[:100])
    return dict(line.split('=', 1) for line in body.splitlines() if '=' in line)['ip']


def client():
    print(json.dumps({'pid': os.getpid(), 'birth': birth(), 'exe': sys.executable}), flush=True)
    held = None
    held_udp = None
    for line in sys.stdin:
        command = json.loads(line)
        try:
            if command == 'existing':
                answer = {'ip': trace(held)}
            elif command == 'ipv6':
                with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s:
                    s.settimeout(5)
                    s.bind(('::', 0))
                    source_port = s.getsockname()[1]
                    error = s.connect_ex(('2606:4700:4700::1111', 443))
                    answer = {'connectError': error, 'sourcePort': source_port}
                    if error == 0:
                        try:
                            with ssl.create_default_context().wrap_socket(s, server_hostname='one.one.one.one'):
                                answer['tlsSucceeded'] = True
                        except OSError as error:
                            answer['tlsSucceeded'] = False
                            answer['tlsError'] = str(error)
            elif command == 'dns':
                transaction = secrets.token_bytes(2)
                query = transaction + struct.pack('!HHHHH', 0x100, 1, 0, 0, 0) + b'\x03www\x0acloudflare\x03com\x00\x00\x01\x00\x01'
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(12)
                    s.sendto(query, ('1.1.1.1', 53))
                    data = s.recv(4096)
                    assert data[:2] == transaction
                    flags, _, answers = struct.unpack('!HHH', data[2:8])
                    assert flags & 15 == 0 and answers > 0
                    answer = {'answers': answers, 'sourcePort': s.getsockname()[1]}
            elif command == 'udp':
                transaction = secrets.token_bytes(12)
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(12)
                    s.sendto(struct.pack('!HHI', 1, 0, 0x2112A442) + transaction, ('74.125.250.129', 19302))
                    data = s.recv(2048)
                    assert data[8:20] == transaction
                    offset, address = 20, None
                    while offset + 4 <= len(data):
                        kind, length = struct.unpack('!HH', data[offset:offset+4])
                        value = data[offset+4:offset+4+length]
                        if kind == 0x20 and value[1] == 1:
                            address = socket.inet_ntoa(bytes(a ^ b for a, b in zip(value[4:8], b'\x21\x12\xa4\x42')))
                        offset += 4 + ((length + 3) // 4) * 4
                    assert address, 'No STUN mapped address'
                    answer = {'ip': address}
            elif isinstance(command, dict) and command.get('dnsName'):
                transaction = secrets.token_bytes(2)
                name = command['dnsName']
                labels = b''.join(bytes([len(label)]) + label.encode() for label in name.split('.')) + b'\x00'
                query = transaction + struct.pack('!HHHHH', 0x100, 1, 0, 0, 0) + labels + b'\x00\x01\x00\x01'
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                    s.settimeout(12)
                    s.sendto(query, ('1.1.1.1', 53))
                    data = s.recv(4096)
                    assert data[:2] == transaction
                    flags, _, answers = struct.unpack('!HHH', data[2:8])
                    offset, addresses = len(query), []
                    for _ in range(answers):
                        while data[offset]:
                            if data[offset] & 0xc0 == 0xc0:
                                offset += 2
                                break
                            offset += 1 + data[offset]
                        else:
                            offset += 1
                        kind, _, _, length = struct.unpack('!HHIH', data[offset:offset+10])
                        offset += 10
                        if kind == 1 and length == 4:
                            addresses.append(socket.inet_ntoa(data[offset:offset+4]))
                        offset += length
                    answer = {'name': name, 'rcode': flags & 15, 'answers': answers, 'addresses': addresses}
            elif isinstance(command, dict) and command.get('udpHeld'):
                if held_udp is None:
                    held_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                    held_udp.settimeout(12)
                transaction = secrets.token_bytes(12)
                held_udp.sendto(struct.pack('!HHI', 1, 0, 0x2112A442) + transaction, ('74.125.250.129', 19302))
                data = held_udp.recv(2048)
                assert data[8:20] == transaction
                offset, address = 20, None
                while offset + 4 <= len(data):
                    kind, length = struct.unpack('!HH', data[offset:offset+4])
                    value = data[offset+4:offset+4+length]
                    if kind == 0x20 and value[1] == 1:
                        address = socket.inet_ntoa(bytes(a ^ b for a, b in zip(value[4:8], b'\x21\x12\xa4\x42')))
                    offset += 4 + ((length + 3) // 4) * 4
                assert address, 'No STUN mapped address'
                answer = {'ip': address, 'sourcePort': held_udp.getsockname()[1]}
            else:
                host = command.get('host', '1.1.1.1')
                connection = http.client.HTTPSConnection(host, timeout=18)
                if command.get('ip'):
                    context = ssl.create_default_context()
                    if command.get('noSNI'):
                        context.check_hostname = False
                    raw = socket.create_connection((command['ip'], 443), timeout=18)
                    connection.sock = context.wrap_socket(raw, server_hostname=None if command.get('noSNI') else host)
                address = trace(connection)
                answer = {'ip': address, 'sourcePort': connection.sock.getsockname()[1] if connection.sock else None}
                if command.get('hold'):
                    held = connection
                else:
                    connection.close()
            print(json.dumps(answer), flush=True)
        except Exception as error:
            print(json.dumps({'error': str(error)}), flush=True)


def profile():
    class Blob(ctypes.Structure):
        _fields_ = [('size', wintypes.DWORD), ('data', ctypes.POINTER(ctypes.c_ubyte))]
    data = (Path(os.environ['LOCALAPPDATA']) / 'local.cloaklink.desktop/profile.dpapi').read_bytes()
    buffer = (ctypes.c_ubyte * len(data)).from_buffer_copy(data)
    source, target = Blob(len(data), buffer), Blob()
    crypt = ctypes.WinDLL('crypt32', use_last_error=True)
    crypt.CryptUnprotectData.argtypes = [ctypes.POINTER(Blob), ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(Blob)]
    if not crypt.CryptUnprotectData(ctypes.byref(source), None, None, None, None, 1, ctypes.byref(target)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return json.loads(ctypes.string_at(target.data, target.size))
    finally:
        kernel = ctypes.WinDLL('kernel32')
        kernel.LocalFree.argtypes = [ctypes.c_void_p]
        kernel.LocalFree(target.data)


def run():
    assert ctypes.windll.shell32.IsUserAnAdmin(), 'Administrator terminal required'
    assert not ps("@(Get-NetAdapter | Where-Object {$_.Name -like 'CloakLink*'}).Name"), 'Existing CloakLink adapter; stop rather than disturb it'
    cases = ['Direct baseline', 'Real VPN baseline', 'PID isolation from same EXE', 'Acknowledged live swap', 'Existing flow retains route', 'Targeted close', 'EXE rule', 'CIDR rule', 'Exact domain and wildcard', 'VPN default with Direct exception', 'UDP PID egress', 'DNS through VPN', 'IPv6 guard', 'LAN bypass', 'Disconnect restores baseline']
    edges = '--edges' in sys.argv
    if edges:
        cases += ['Shared-IP hostname separation', 'Missing hostname fallback', 'DoH visible SNI', 'ECH capability', 'Local-zone DNS', 'UDP association lifetime and targeted close', 'LAN proxy isolation/auth/IPv6', 'Two-minute live-swap stability', 'Proxy crash isolation', 'Capture crash and revision reset', 'VPN failure without Direct fallback', 'Cloak failure without Direct fallback']
    evidence = {'casesPlanned': cases, 'observations': [], 'started': time.strftime('%Y-%m-%dT%H:%M:%S%z')}
    EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
    children, files = [], []
    adapter, dll = None, None
    direct = None
    runtime = Path(tempfile.mkdtemp(prefix='tun-proof-', dir=ROOT / '.amp/in'))

    def record(name, **values):
        evidence['observations'].append({'case': name, **values})
        EVIDENCE.write_text(json.dumps(evidence, indent=2))
        print(name, json.dumps(values), flush=True)

    def spawn(args, log):
        handle = (runtime / log).open('w')
        files.append(handle)
        child = subprocess.Popen([str(a) for a in args], cwd=runtime, stdout=handle, stderr=handle)
        children.append(child)
        return child

    def wait_log(name, text, child, seconds=65):
        end = time.monotonic() + seconds
        while time.monotonic() < end:
            if text in (runtime / name).read_text(errors='replace'):
                return
            assert child.poll() is None, f'{name}: process exited'
            time.sleep(.25)
        raise TimeoutError(f'{name}: {text} not observed')

    def worker():
        child = subprocess.Popen([sys.executable, '-u', str(Path(__file__).resolve()), '--client'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        children.append(child)
        return child, json.loads(child.stdout.readline())

    def ask(child, command=None):
        answer = request(child,command)
        assert 'error' not in answer, answer
        return answer

    def request(child, command=None):
        child.stdin.write(json.dumps(command or {}) + '\n')
        child.stdin.flush()
        answer = json.loads(child.stdout.readline())
        return answer

    try:
        sid = ps('[Security.Principal.WindowsIdentity]::GetCurrent().User.Value')
        subprocess.run(['icacls.exe', str(runtime), '/inheritance:r', '/grant:r', f'*{sid}:(OI)(CI)F'], check=True, capture_output=True)
        def routes():
            return sorted(json.loads(ps("@(Get-NetRoute | Select-Object InterfaceAlias,DestinationPrefix,NextHop,RouteMetric) | ConvertTo-Json -Compress")), key=lambda r: json.dumps(r, sort_keys=True))

        before_routes = routes()
        saved = Path(os.environ['LOCALAPPDATA']) / 'local.cloaklink.desktop'
        protected = [saved/'profile.dpapi', saved/'settings.dpapi', saved/'settings.json', ROOT/'tools/sing-box.exe']
        hashes = {str(path):hashlib.sha256(path.read_bytes()).hexdigest() for path in protected}
        network = json.loads(ps("$r=Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' | Sort-Object @{Expression={$_.RouteMetric+$_.ifMetric}} | Select-Object -First 1; @{physical=$r.InterfaceAlias;gateway=$r.NextHop;dns=@(Get-DnsClientServerAddress -InterfaceIndex $r.ifIndex -AddressFamily IPv4).ServerAddresses[0];routes=@(Get-NetRoute | Where-Object {$_.NextHop -in @('0.0.0.0','::') -and $_.DestinationPrefix -notin @('0.0.0.0/0','::/0')} | Select-Object -ExpandProperty DestinationPrefix)} | ConvertTo-Json -Compress"))
        a, ia = worker()
        b, ib = worker()
        direct = ask(a)['ip']
        record('Direct baseline', ip=direct, network=network, workers=[ia, ib])
        p = profile()
        meta = p['metadata']
        cloak_port, api_port = unused_port(), unused_port()
        secret = secrets.token_hex(32)
        (runtime / 'cloak.json').write_text(json.dumps({'Transport':'direct','ProxyMethod':'openvpn','EncryptionMethod':'aes-gcm','UID':p['uid'],'PublicKey':p['publicKey'],'ServerName':meta['sni'],'BrowserSig':'chrome','NumConn':8,'StreamTimeout':300}))
        vpn_name = 'CloakLink Proof VPN'
        tun_name = 'CloakLink Proof Route'
        dll = ctypes.WinDLL(str(ROOT / 'tools/wintun.dll'), use_last_error=True)
        dll.WintunCreateAdapter.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR, ctypes.c_void_p]
        dll.WintunCreateAdapter.restype = wintypes.HANDLE
        dll.WintunCloseAdapter.argtypes = [wintypes.HANDLE]
        adapter = dll.WintunCreateAdapter(vpn_name, 'CloakLink', None)
        if not adapter:
            raise ctypes.WinError(ctypes.get_last_error())
        source = Path(os.environ['ProgramFiles']) / 'OpenVPN/bin'
        for path in source.iterdir():
            if path.suffix.lower() == '.dll' or path.name == 'openvpn.exe':
                shutil.copy2(path, runtime / path.name)
        shutil.copy2(ROOT / 'tools/wintun.dll', runtime / 'wintun.dll')
        ovpn = f'client\ndev tun\nwindows-driver wintun\ndev-node "{vpn_name}"\ndisable-dco\nproto tcp-client\nremote 127.0.0.1 {cloak_port}\nnobind\nresolv-retry 10\nconnect-retry-max 2\nconnect-timeout 15\npersist-key\nremote-cert-tls server\ntls-version-min 1.2\nkey-direction 1\ncipher {p["cipher"]}\ndata-ciphers {p["dataCiphers"]}\nauth {p["auth"]}\nroute-nopull\nroute 0.0.0.0 0.0.0.0 vpn_gateway 9999\nverb 3\n'
        for label, key in [('ca','ca'),('cert','cert'),('key','privateKey'),('tls-auth','tlsAuth')]:
            ovpn += f'<{label}>\n{p[key]}\n</{label}>\n'
        (runtime / 'client.ovpn').write_text(ovpn)
        cloak = spawn([ROOT / 'tools/ck-client.exe', '-c','cloak.json','-s',meta['serverIp'],'-p',meta['cloakPort'],'-i','127.0.0.1','-l',cloak_port], 'cloak.log')
        time.sleep(2)
        vpn = spawn([runtime / 'openvpn.exe','--config','client.ovpn'], 'openvpn.log')
        wait_log('openvpn.log', 'Initialization Sequence Completed', vpn)
        ps(f"$end=(Get-Date).AddSeconds(15); do {{ if(Get-NetIPAddress -InterfaceAlias '{vpn_name}' -AddressFamily IPv4 | Where-Object AddressState -eq Preferred) {{exit 0}}; Start-Sleep -Milliseconds 200 }} while((Get-Date) -lt $end); throw 'DAD timeout'")
        excluded = sorted(set(network['routes'] + ['10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','127.0.0.0/8','224.0.0.0/4','255.255.255.255/32','::1/128','fc00::/7','fe80::/10','ff00::/8',meta['serverIp']+'/32']))
        config = {'log':{'level':'info','timestamp':True}, 'dns':{'servers':[{'type':'udp','tag':'remote','server':'1.1.1.1','detour':'vpn'},{'type':'udp','tag':'local','server':network['dns'],'detour':'direct'}], 'rules':[{'domain_suffix':['local','lan','home.arpa'],'server':'local'}], 'final':'remote','strategy':'ipv4_only','reverse_mapping':True}, 'inbounds':[{'type':'tun','tag':'capture','interface_name':tun_name,'address':['172.31.255.1/30','fd7a:ca0a:11::1/126'],'mtu':1400,'auto_route':True,'strict_route':True,'stack':'mixed','route_exclude_address':excluded}], 'outbounds':[{'type':'direct','tag':'direct','bind_interface':network['physical']},{'type':'direct','tag':'vpn','bind_interface':vpn_name}], 'route':{'rule_set':[{'type':'cloaklink','tag':'cloaklink-live'}],'rules':[{'port':53,'action':'hijack-dns'},{'ip_cidr':excluded,'action':'route','outbound':'direct'},{'action':'sniff'},{'ip_version':6,'rule_set':'cloaklink-live','action':'reject'},{'rule_set':'cloaklink-live','action':'route','outbound':'vpn'}], 'final':'direct','default_domain_resolver':'remote'}, 'experimental':{'clash_api':{'external_controller':f'127.0.0.1:{api_port}','secret':secret}}}
        config['log']['level'] = 'debug'
        (runtime / 'routing.json').write_text(json.dumps(config))
        engine_path = ROOT / 'tools/cloaklink-engine-spike/cloaklink-engine.exe'
        checked = subprocess.run([str(engine_path),'check','-c',str(runtime/'routing.json')], capture_output=True, text=True)
        assert checked.returncode == 0, checked.stderr
        engine = spawn([engine_path,'run','-c','routing.json'], 'routing.log')
        wait_log('routing.log','sing-box started',engine,20)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def api(path='/cloaklink/policy', method='GET', body=None):
            req = urllib.request.Request(f'http://127.0.0.1:{api_port}{path}', data=json.dumps(body).encode() if body is not None else None, method=method, headers={'Authorization':'Bearer '+secret,'Content-Type':'application/json'})
            with opener.open(req,timeout=6) as response:
                data = response.read()
                return json.loads(data) if data else None

        def update(rules=(), default='direct'):
            before = api()
            start = time.monotonic()
            active = api(method='PUT',body={'baseRevision':before['revision'],'default':default,'rules':list(rules)})
            assert api() == active
            return {'active':active,'ackMs':round((time.monotonic()-start)*1000,2)}

        def rule(name, route, **match):
            return {'id':name,'route':route,'match':match}

        vpn_ip = ask(a)['ip']
        assert vpn_ip != direct, 'VPN did not change public egress'
        record('Real VPN baseline', ip=vpn_ip, enginePID=engine.pid, vpnPID=vpn.pid, cloakPID=cloak.pid, sha256=hashlib.sha256(engine_path.read_bytes()).hexdigest())
        ack = update([rule('only-a','vpn',process={'pid':ia['pid'],'birth':ia['birth']})])
        held = ask(a, {'hold':True})
        control = ask(b)
        assert held['ip'] == vpn_ip and control['ip'] == direct
        connections = api('/connections')['connections']
        selected = next(c for c in connections if c['metadata'].get('sourcePort') == str(held['sourcePort']) or c['metadata'].get('sourcePort') == held['sourcePort'])
        assert selected['metadata']['processID'] == ia['pid'], selected
        assert selected['metadata']['processBirth'] == ia['birth'], selected
        record('PID isolation from same EXE', a=held, b=control, acknowledgement=ack, flow=selected)
        ack = update([rule('only-b','vpn',process={'pid':ib['pid'],'birth':ib['birth']})])
        aa, bb = ask(a), ask(b)
        assert aa['ip'] == direct and bb['ip'] == vpn_ip
        record('Acknowledged live swap', a=aa,b=bb,acknowledgement=ack, engineStillRunning=engine.poll() is None)
        assert ask(a,'existing')['ip'] == vpn_ip
        old = next(c for c in api('/connections')['connections'] if c['id'] == selected['id'])
        assert old['metadata']['cloaklink'] == selected['metadata']['cloaklink']
        record('Existing flow retains route', flow=old)
        api('/connections/'+selected['id'], 'DELETE')
        assert selected['id'] not in [c['id'] for c in api('/connections')['connections']]
        assert ask(a)['ip'] == direct
        record('Targeted close', closedID=selected['id'], newFlowIP=direct)
        for name, rules, command in [
            ('EXE rule',[rule('exe','vpn',exe=ia['exe'])],{}),
            ('CIDR rule',[rule('ip','vpn',ipCidr='1.1.1.1/32')],{}),
            ('Exact domain',[rule('domain','vpn',domain='www.cloudflare.com')],{'host':'www.cloudflare.com'}),
            ('Wildcard domain',[rule('wildcard','vpn',wildcard='*.cloudflare.com')],{'host':'www.cloudflare.com'}),
        ]:
            ack = update(rules)
            result = ask(a,command)
            assert result['ip'] == vpn_ip, (name,result)
            record(name, result=result, acknowledgement=ack)
            if name == 'EXE rule':
                assert ask(b)['ip'] == vpn_ip
            else:
                # Same destination with the match removed must use Direct.
                update()
                control = ask(a,command)
                assert control['ip'] == direct, (name,control)
                record(name+' negative control', result=control)
        ack = update([rule('direct-a','direct',process={'pid':ia['pid'],'birth':ia['birth']})],default='vpn')
        aa, bb = ask(a), ask(b)
        assert aa['ip'] == direct and bb['ip'] == vpn_ip
        record('VPN default with Direct exception',a=aa,b=bb,acknowledgement=ack)
        update([rule('udp-a','vpn',process={'pid':ia['pid'],'birth':ia['birth']})])
        ua, ub = ask(a,'udp'), ask(b,'udp')
        assert ua['ip'] == vpn_ip and ub['ip'] == direct
        record('UDP PID egress',a=ua,b=ub)
        update()
        dns = ask(a,'dns')
        dns_logs = [line for line in (runtime/'routing.log').read_text(errors='replace').splitlines() if '1.1.1.1:53' in line and 'outbound/direct[vpn]' in line]
        assert dns_logs, 'No VPN DNS outbound logged'
        record('DNS through VPN', result=dns, vpnOutboundLog=dns_logs[-1])
        update(default='vpn')
        ipv6 = ask(a,'ipv6')
        assert ipv6['connectError'] != 0 or ipv6.get('tlsSucceeded') is False, ipv6
        ipv6_logs = [line for line in (runtime/'routing.log').read_text(errors='replace').splitlines() if '2606:4700:4700::1111' in line or 'reject' in line]
        assert any('reject' in line and 'cloaklink-live' in line for line in ipv6_logs), ipv6_logs
        record('IPv6 guard',result=ipv6, log=ipv6_logs[-8:], limitation='No physical IPv6 default route: Direct IPv6 Internet delivery remains unproven')
        ping = subprocess.run(['ping.exe','-n','1','-w','2000',network['gateway']], capture_output=True,text=True)
        record('LAN bypass',exitCode=ping.returncode, output=ping.stdout)
        assert ping.returncode == 0
        assert all(c.poll() is None for c in [engine,vpn,cloak])
        record('Transport lifetime', enginePID=engine.pid, vpnPID=vpn.pid, cloakPID=cloak.pid, allStillRunning=True)
        if edges:
            def flow_for(result):
                return next(c for c in api('/connections')['connections'] if c['metadata']['sourcePort'] == str(result['sourcePort']))

            # Both requests go to the same literal address, without a DNS lookup.
            ack = update([rule('host-only','vpn',domain='one.one.one.one')])
            one = ask(a,{'ip':'1.1.1.1','host':'one.one.one.one','hold':True})
            one_flow = flow_for(one)
            two = ask(b,{'ip':'1.1.1.1','host':'cloudflare-dns.com','hold':True})
            two_flow = flow_for(two)
            assert one['ip'] == vpn_ip and two['ip'] == direct, (one,two)
            assert one_flow['metadata']['destinationIP'] == two_flow['metadata']['destinationIP'] == '1.1.1.1'
            assert one_flow['metadata']['host'] == 'one.one.one.one' and two_flow['metadata']['host'] == 'cloudflare-dns.com'
            record('Shared-IP hostname separation',a=one,b=two,flows=[one_flow,two_flow],acknowledgement=ack)
            unknown = ask(a,{'ip':'1.1.1.1','host':'one.one.one.one','noSNI':True,'hold':True})
            unknown_flow = flow_for(unknown)
            assert unknown['ip'] == direct and not unknown_flow['metadata']['host'], unknown_flow
            record('Missing hostname fallback',result=unknown,flow=unknown_flow)
            update([rule('cached-dns','vpn',domain='one.one.one.one')])
            seeded = ask(a,{'dnsName':'one.one.one.one'})
            assert '1.1.1.1' in seeded['addresses'], seeded
            cached = ask(a,{'ip':'1.1.1.1','host':'cloudflare-dns.com','noSNI':True,'hold':True})
            cached_flow = flow_for(cached)
            record('Cached DNS with hidden hostname',dns=seeded,result=cached,flow=cached_flow,intendedHTTPHost='cloudflare-dns.com',limitation='A DNS reverse-map hint is not authoritative identification of the TLS target')
            visible = ask(a,{'ip':'1.1.1.1','host':'cloudflare-dns.com','hold':True})
            visible_flow = flow_for(visible)
            assert visible['ip'] == direct and visible_flow['metadata']['host'] == 'cloudflare-dns.com', visible_flow
            record('Cached DNS versus visible SNI',result=visible,flow=visible_flow)
            update([rule('doh-target','vpn',domain='www.cloudflare.com')])
            curl = subprocess.run(['curl.exe','--noproxy','*','--ipv4','--verbose','--silent','--show-error','--max-time','20','--doh-url','https://cloudflare-dns.com/dns-query','--resolve','cloudflare-dns.com:443:1.1.1.1','https://www.cloudflare.com/cdn-cgi/trace'], capture_output=True,text=True,timeout=25)
            assert curl.returncode == 0, curl.stderr
            doh_ip = dict(line.split('=',1) for line in curl.stdout.splitlines() if '=' in line)['ip']
            assert doh_ip == vpn_ip, curl.stdout
            record('DoH visible SNI',ip=doh_ip,exitCode=curl.returncode,resolverDiagnostics=[line for line in curl.stderr.splitlines() if 'DoH' in line])
            broken_doh = subprocess.run(['curl.exe','--noproxy','*','--ipv4','--silent','--show-error','--max-time','10','--doh-url',f'https://127.0.0.1:{unused_port()}/dns-query','https://www.cloudflare.com/cdn-cgi/trace'],capture_output=True,text=True,timeout=15)
            assert broken_doh.returncode == 6 and not broken_doh.stdout, (broken_doh.returncode,broken_doh.stdout,broken_doh.stderr)
            record('DoH unavailable does not silently fall back',exitCode=broken_doh.returncode,diagnostic=broken_doh.stderr)
            ech = subprocess.run(['curl.exe','--noproxy','*','--ech','hard','--max-time','5','https://1.1.1.1/cdn-cgi/trace'], capture_output=True,text=True,timeout=10)
            record('ECH capability',exitCode=ech.returncode,diagnostic=ech.stderr,unproven='No negotiated ECH proof from this client')
            update()
            for suffix in ['local','lan','home.arpa']:
                result = ask(a,{'dnsName':'cloaklink-proof-'+secrets.token_hex(4)+'.'+suffix})
                log_lines = re.sub(r'\x1b\[[0-9;]*m','',(runtime/'routing.log').read_text(errors='replace')).splitlines()
                exchange_line = next(line for line in log_lines if 'dns: exchange '+result['name']+'. IN A' in line)
                connection_id = re.search(r'\[(\d+) ',exchange_line)[1]
                local_matches = [line for line in log_lines if '['+connection_id+' ' in line]
                assert any('=> route(local)' in line for line in local_matches), local_matches
                assert any('outbound/direct[direct]' in line and network['dns']+':53' in line for line in log_lines)
                record('Local-zone DNS '+suffix,result=result,log=local_matches[-8:])
            update([rule('udp-held','vpn',process={'pid':ia['pid'],'birth':ia['birth']})])
            udp_old = ask(a,{'udpHeld':True})
            udp_flow = flow_for(udp_old)
            assert udp_old['ip'] == vpn_ip
            update()
            udp_existing = ask(a,{'udpHeld':True})
            assert udp_existing['ip'] == vpn_ip and ask(a,'udp')['ip'] == direct
            api('/connections/'+udp_flow['id'],'DELETE')
            udp_new = ask(a,{'udpHeld':True})
            assert udp_new['ip'] == direct
            record('UDP association lifetime and targeted close',before=udp_old,existing=udp_existing,afterClose=udp_new,originalFlow=udp_flow)
            lan = json.loads(ps(f"Get-NetIPAddress -InterfaceAlias '{network['physical']}' -AddressFamily IPv4 | Where-Object AddressState -eq Preferred | Select-Object -First 1 IPAddress,PrefixLength | ConvertTo-Json -Compress"))
            import ipaddress
            subnet = str(ipaddress.ip_network(f"{lan['IPAddress']}/{lan['PrefixLength']}",strict=False))
            proxy_user, proxy_password = 'proof', secrets.token_hex(16)
            http_port, socks_port = unused_port(), unused_port()
            proxy_config = {'log':{'level':'debug','timestamp':True},'dns':{'servers':[{'type':'udp','tag':'remote','server':'1.1.1.1','detour':'vpn'}],'final':'remote','strategy':'ipv4_only','reverse_mapping':True},'inbounds':[{'type':kind,'tag':'lan-'+kind,'listen':lan['IPAddress'],'listen_port':port,'users':[{'username':proxy_user,'password':proxy_password}]} for kind,port in [('http',http_port),('socks',socks_port)]],'outbounds':[{'type':'direct','tag':'vpn','bind_interface':vpn_name}],'route':{'default_domain_resolver':'remote','rules':[{'ip_version':6,'action':'reject'},{'network':'udp','action':'reject'},{'source_ip_cidr':[subnet],'action':'route','outbound':'vpn'},{'action':'reject'}]}}
            (runtime/'proxy.json').write_text(json.dumps(proxy_config))
            proxy = spawn([engine_path,'run','-c','proxy.json'],'proxy.log')
            wait_log('proxy.log','sing-box started',proxy,20)

            def proxy_probe(kind, password=proxy_password, ipv6=False):
                s = socket.create_connection((lan['IPAddress'],http_port if kind=='http' else socks_port),timeout=10)
                s.settimeout(15)
                try:
                    if kind == 'http':
                        credentials = base64.b64encode(f'{proxy_user}:{password}'.encode()).decode()
                        s.sendall(f'CONNECT 1.1.1.1:443 HTTP/1.1\r\nHost: 1.1.1.1:443\r\nProxy-Authorization: Basic {credentials}\r\n\r\n'.encode())
                        data = b''
                        while not data.endswith(b'\r\n\r\n'):
                            part = s.recv(1)
                            if not part:
                                raise EOFError('Proxy closed before CONNECT response')
                            data += part
                            assert len(data) < 8192
                        if b' 200 ' not in data.split(b'\r\n')[0]:
                            return {'denied':data.split(b'\r\n')[0].decode()}
                    else:
                        from test_spike import exact
                        s.sendall(b'\x05\x01\x02')
                        assert exact(s,2) == b'\x05\x02'
                        user,password_bytes = proxy_user.encode(),password.encode()
                        s.sendall(b'\x01'+bytes([len(user)])+user+bytes([len(password_bytes)])+password_bytes)
                        authenticated = exact(s,2)
                        if authenticated != b'\x01\x00':
                            return {'denied':authenticated.hex()}
                        destination = b'\x04'+socket.inet_pton(socket.AF_INET6,'2606:4700:4700::1111') if ipv6 else b'\x01'+socket.inet_aton('1.1.1.1')
                        s.sendall(b'\x05\x01\x00'+destination+struct.pack('!H',443))
                        reply = exact(s,4)
                        if reply[1] != 0:
                            return {'denied':'SOCKS reply '+str(reply[1])}
                        exact(s,(16 if reply[3]==4 else 4)+2)
                    with ssl.create_default_context().wrap_socket(s,server_hostname='one.one.one.one') as tls:
                        connection = http.client.HTTPSConnection('one.one.one.one',timeout=15)
                        connection.sock = tls
                        return {'ip':trace(connection)}
                finally:
                    s.close()

            for default in ['direct','vpn','direct']:
                update(default=default)
                pc = ask(a)
                assert pc['ip'] == (direct if default=='direct' else vpn_ip)
                results = {kind:proxy_probe(kind) for kind in ['http','socks']}
                assert all(r.get('ip')==vpn_ip for r in results.values()), results
                record('LAN proxy isolation '+default,pc=pc,proxies=results)
            denied = {}
            for kind in ['http','socks']:
                try:
                    denied[kind] = proxy_probe(kind,password='wrong')
                except (ConnectionResetError, EOFError) as error:
                    denied[kind] = {'denied':str(error)}
            assert all('denied' in r for r in denied.values()), denied
            assert 'authentication failed' in (runtime/'proxy.log').read_text(errors='replace')
            try:
                denied_ipv6 = proxy_probe('socks',ipv6=True)
            except (ConnectionResetError, EOFError) as error:
                denied_ipv6 = {'denied':str(error)}
            assert 'denied' in denied_ipv6, denied_ipv6
            record('LAN proxy auth and IPv6',wrongPassword=denied,ipv6=denied_ipv6,limitation='Same-machine LAN-interface clients; no second device/firewall traversal test')
            # Hold unrelated Direct traffic while repeatedly replacing the policy.
            update()
            ask(a,{'hold':True})
            ask(b,{'hold':True})
            started = time.monotonic()
            samples = []
            for i in range(24):
                tick = time.monotonic()
                selected, other, identity = (a,b,ia) if i%2==0 else (b,a,ib)
                ack = update([rule('soak-'+str(i),'vpn',process={'pid':identity['pid'],'birth':identity['birth']})])
                assert ask(selected)['ip'] == vpn_ip and ask(other)['ip'] == direct
                assert ask(a,'existing')['ip'] == ask(b,'existing')['ip'] == direct
                assert all(c.poll() is None for c in [engine,vpn,cloak,proxy])
                samples.append({'round':i,'elapsed':round(time.monotonic()-started,2),**ack})
                time.sleep(max(0,5-(time.monotonic()-tick)))
            record('Two-minute live-swap stability',elapsed=round(time.monotonic()-started,2),samples=samples,updates=24,newHTTPSChecks=48,existingHTTPSChecks=48)
            proxy.kill()
            proxy.wait(timeout=10)
            update(default='vpn')
            assert ask(a)['ip'] == vpn_ip
            record('Proxy crash isolation',pcIP=vpn_ip,captureAlive=engine.poll() is None)
            proxy = spawn([engine_path,'run','-c','proxy.json'],'proxy-recovery.log')
            wait_log('proxy-recovery.log','sing-box started',proxy,20)
            assert proxy_probe('http')['ip'] == vpn_ip
            engine.kill()
            engine.wait(timeout=10)
            assert ask(a)['ip'] == direct
            assert not ps(f"@(Get-NetAdapter | Where-Object Name -eq '{tun_name}').Name")
            record('Capture crash cleanup',pcIP=direct,vpnAlive=vpn.poll() is None,cloakAlive=cloak.poll() is None)
            engine = spawn([engine_path,'run','-c','routing.json'],'routing-recovery.log')
            wait_log('routing-recovery.log','sing-box started',engine,20)
            assert api()['revision']=='0' and ask(a)['ip']==vpn_ip
            record('Capture restart resets policy',active=api(),pcIP=vpn_ip,newEnginePID=engine.pid)
            update([rule('failure-selected','vpn',process={'pid':ia['pid'],'birth':ia['birth']})])
            vpn.kill()
            vpn.wait(timeout=10)
            failed = request(a)
            assert 'error' in failed, failed
            assert ask(b)['ip']==direct
            try:
                outcome = proxy_probe('http')
            except (OSError, EOFError, http.client.HTTPException) as error:
                outcome = {'error':str(error)}
            assert 'ip' not in outcome, outcome
            record('VPN failure without Direct fallback',selected=failed,directControl=direct,proxy=outcome,limitation='Harness teardown is explicit; not app heartbeat proof')
            vpn = spawn([runtime/'openvpn.exe','--config','client.ovpn'],'openvpn-recovery.log')
            wait_log('openvpn-recovery.log','Initialization Sequence Completed',vpn)
            time.sleep(2)
            assert ask(a)['ip']==vpn_ip and ask(b)['ip']==direct
            record('VPN recovery',selectedIP=vpn_ip,directControl=direct,newVPNPID=vpn.pid)
            cloak.kill()
            cloak.wait(timeout=10)
            failed = request(a)
            assert 'error' in failed, failed
            assert ask(b)['ip']==direct
            record('Cloak failure without Direct fallback',selected=failed,directControl=direct)
        evidence['result'] = 'PASS'
    except Exception:
        evidence['result'] = 'FAIL'
        evidence['failure'] = traceback.format_exc()
        print(evidence['failure'],flush=True)
    finally:
        for child in reversed(children):
            if child.poll() is None:
                child.terminate()
                try:
                    child.wait(timeout=12)
                except subprocess.TimeoutExpired:
                    child.kill()
                    child.wait()
        if adapter:
            dll.WintunCloseAdapter(adapter)
        for handle in files:
            handle.close()
        for name in ['routing.log','openvpn.log','cloak.log','proxy.log','proxy-recovery.log','routing-recovery.log','openvpn-recovery.log']:
            path = runtime / name
            if path.exists():
                shutil.copy2(path,EVIDENCE.parent / (EVIDENCE.stem+'-'+name))
        shutil.rmtree(runtime)
        try:
            restored = trace(http.client.HTTPSConnection('1.1.1.1',timeout=18))
            adapters = ps("@(Get-NetAdapter | Where-Object {$_.Name -like 'CloakLink*'}).Name")
            routes_restored = routes() == before_routes
            files_unchanged = all(hashlib.sha256(path.read_bytes()).hexdigest() == hashes[str(path)] for path in protected)
            record('Disconnect restores baseline', ip=restored, matchesBaseline=restored==direct, routesRestored=routes_restored, protectedFilesUnchanged=files_unchanged, remainingAdapters=adapters, remainingChildren=[c.pid for c in children if c.poll() is None])
            assert restored == direct and not adapters and routes_restored and files_unchanged
        except Exception:
            evidence['cleanupFailure'] = traceback.format_exc()
            evidence['result'] = 'FAIL'
        EVIDENCE.write_text(json.dumps(evidence,indent=2))
    return 0 if evidence['result'].startswith('PASS') else 1


if __name__ == '__main__':
    if '--client' in sys.argv:
        client()
    else:
        sys.exit(run())
