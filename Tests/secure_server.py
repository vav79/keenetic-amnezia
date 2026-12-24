"""A short-lived HTTPS router on loopback. No change to system trust."""
import hashlib, http.server, json, os, pathlib, secrets, ssl, subprocess, sys, tempfile, threading, uuid

import base64, hmac
use_v4 = "--ndw4" in sys.argv
# Synthetic fixture, calculated independently with Node crypto.argon2Sync.
# Test password demo-secret-string, 1024 KiB, t=2, p=1, 64 bytes.
fixture = base64.b64decode("h0uFAngMB1BYPANZhI7GPiqF3jkHJXnfv+0t/18szbDLx4MOsc30Bdmud7jAugF4LZ+8fjj/lVB+EvgPsuKqhg==")
def enc(x):
    return base64.b64encode(x).decode("ascii")

def phase(router, cookie, fields):
    def answer(obj):
        router.reply(401, headers={"X-NDM-Data":enc(json.dumps(obj).encode())})
    def mac(key, value):
        return hmac.digest(key, value.encode(), "sha3_512")
    if fields.get("login") != "test-user" or not cookie or cookie not in sessions:
        issues.append("invalid account/session")
        return answer({"error":"denied"})
    if "nonce" not in fields or "password" in fields:
        issues.append("unexpected downgrade")
        return answer({"error":"wrong method"})
    nonce=fields["nonce"]
    state=sessions[cookie]
    if type(state) is str:
        assert len(base64.b64decode(nonce))==16
        salt=enc(b"DomSetNDW4-salt!")
        combined=nonce+enc(secrets.token_bytes(16))
        message=f"login1=test-user,nonce1={nonce};iter2=2,memcost2=1024,nonce2={combined},salt2={salt};login3=test-user,nonce3={combined}"
        sessions[cookie]=(combined,message,"proof")
        return answer({"salt":salt,"iter":"2","nonce":combined,"memcost":1024})
    expected,message,name=state
    assert nonce==expected
    client=mac(fixture,"NDW4 Interactive Client Key")
    stored=hashlib.sha3_512(client).digest()
    mask=mac(stored,message)
    received=base64.b64decode(fields[name])
    restored=bytes(a^b for a,b in zip(mask,received))
    if len(received)!=64 or not hmac.compare_digest(stored,hashlib.sha3_512(restored).digest()):
        del sessions[cookie]
        return answer({"e":"reject"})
    if name=="proof":
        sig=enc(mac(mac(fixture,"NDW4 Interactive Server Key"),message))
        sessions[cookie]=(nonce,message+";signature4="+sig,"signature-proof")
        return answer({"signature":sig})
    sessions[cookie]="active"
    return router.reply(200)

endpoints = {
    'version': {'model': 'TestRouter', 'title': '5.2'},
    'system': {'uptime': '100'},
    'interface': {'Wireguard0': {'type': 'Wireguard', 'state': 'up', 'connected': 'yes'}},
    'ip/hotspot': {'host': [{'name': 'Music', 'active': True}]},
    'ipv6/route':{'route6':[{'destination':'fd45:17::/64','interface':'Bridge0'}]},
    'ipv6/subnets':{'subnet':{'Default':{'interface':'Bridge0','prefixes':{'prefix':[{'prefix':'fd45:17::/64'}]}}}},
    'ipv6/prefixes':{'prefix':[{'prefix':'fd45:17::/64'}]},
    'internet/status': {'internet': True}
}
audit={
    '/rci/service':{'http':True,'upnp':True,'telnet':True},
    '/rci/ip/http':{'security-level':{'private':True},'ssl':{'enable':True},'lockout-policy':{'enable':True},'webdav':{'security-level':{'public':True}}},
    '/rci/interface':{'WifiMaster0/AccessPoint0':{'wps':{'enabled':True},'encryption':{'enable':True},'authentication':{'wpa-psk':{'key':'never-cache-wifi'}}}},
    '/rci/ip/telnet':{'security-level':{'private':True}},
    '/rci/ip/ssh':{'security-level':{'private':True}},
    '/rci/cloud/control2':{'security-level':{'public':True}}
}
endpoints['interface']['WifiMaster0/AccessPoint0']={'type':'WifiAccessPoint','state':'up'}
endpoints['interface']['GigabitEthernet0/Vlan4']={'type':'Vlan','defaultgw':True,'connected':'yes','address':'100.64.0.10'}
sessions = {}
test_posts=0
issues = []
revoked = False
cloud_block = False
rate_limited = False
rate_hits = 0
attempts = 0
outages = 0

class Router(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def reply(self, status, data=None, headers=None):
        body = json.dumps(data or {}).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        for k,v in (headers or {}).items():
            self.send_header(k,v)
        self.end_headers()
        self.wfile.write(body)
    def do_GET(self):
        global attempts, outages, rate_hits
        token = self.headers.get('X-NDMA-TKN')
        cookie = self.headers.get('Cookie')
        if rate_limited:
            rate_hits += 1
            return self.reply(429)
        if cloud_block:
            if token or cookie: issues.append('credentials sent while cloud access blocked')
            return self.reply(403,headers={'x-detail':'Access Denied (0x14)'})
        if self.path == '/auth':
            if token or cookie: issues.append('credentials mixed across sessions')
            nonce = secrets.token_hex(16)
            session = 'sim='+secrets.token_hex(10)
            sessions[session] = nonce
            return self.reply(401,headers={'X-NDM-Realm':'Test Keenetic','X-NDM-Challenge':nonce,
                'WWW-Authenticate':('x-ndw4-interactive endpoint="/auth"' if stage=='no-ndw2' else
                    'x-ndw2-interactive realm="Test Keenetic"'+(', x-ndw4-interactive endpoint="/auth"' if use_v4 else '')),
                'Set-Cookie':session+'; Max-Age=300; Path=/; Secure; HttpOnly; SameSite=Strict'})
        data = endpoints.get(self.path.removeprefix('/rci/show/'))
        if self.path in audit:
            data=audit[self.path]
        elif not self.path.startswith('/rci/show/') or not data:
            issues.append('unexpected URL or redirect followed')
            return self.reply(404)
        if token and cookie: issues.append('cookie in token request')
        if token == 'never-out': issues.append('sent secret with wrong pinned key')
        if token == 'redirect-stop': return self.reply(302,headers={'Location':'/wrong'})
        if revoked: attempts += 1
        if revoked or (token != 'demo-good-token' and sessions.get(cookie) != 'active'):
            return self.reply(401,headers={'WWW-Authenticate':'x-ndw2-interactive realm="Test Keenetic"'})
        if self.path == '/rci/show/interface' and outages:
            outages -= 1
            return self.reply(503)
        self.reply(200,data)
    def do_POST(self):
        global test_posts, rate_hits
        test_posts += 1
        if rate_limited:
            rate_hits += 1
            return self.reply(429)
        if cloud_block:
            issues.append('login submitted while cloud access blocked')
            return self.reply(403)
        if self.path != '/auth':
            issues.append('POST outside auth')
            return self.reply(403)
        cookie = self.headers.get('Cookie')
        challenge = sessions.get(cookie)
        raw = self.rfile.read(int(self.headers['Content-Length']))
        content = json.loads(raw)
        digest = hashlib.md5(b'test-user:Test Keenetic:demo-secret-string').hexdigest()
        if 'demo-secret-string' in raw.decode() or digest in raw.decode(): issues.append('reusable password sent')
        if not challenge:
            issues.append('missing challenge cookie')
            return self.reply(401)
        if stage == 'missing-start':
            if set(content) != {'login','nonce'}: issues.append("unexpected proof after incomplete response")
            return self.reply(401)
        if use_v4 and stage not in ('choose-ndw2','reopen-ndw2'): return phase(self, cookie, content)
        reply = hashlib.sha256((challenge+digest).encode()).hexdigest()
        if content != {'login':'test-user','password':reply}: return self.reply(401)
        sessions[cookie] = 'active'
        self.reply(200)

with tempfile.TemporaryDirectory() as tmp:
    folder = pathlib.Path(tmp)
    (folder/'cert.conf').write_text('''[req]
distinguished_name=dn
x509_extensions=ext
prompt=no
[dn]
CN=localhost
[ext]
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost
''')
    def openssl(command):
        subprocess.run(['openssl']+command.split(),check=True,cwd=tmp,stderr=subprocess.PIPE)
    openssl('req -x509 -newkey rsa:2048 -nodes -days 1 -config cert.conf -keyout key.pem -out cert.pem')
    openssl('x509 -in cert.pem -outform DER -out cert.der')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(folder/'cert.pem',folder/'key.pem')
    with http.server.ThreadingHTTPServer(('127.0.0.1',0),Router) as server:
        server.socket = ctx.wrap_socket(server.socket,server_side=True)
        threading.Thread(target=server.serve_forever,daemon=True).start()
        identity = str(uuid.uuid4())
        def check(phase):
            subprocess.run([sys.argv[1],str(folder/'db'),f'https://localhost:{server.server_port}',
                            identity,str(folder/'cert.der'),phase],env=dict(os.environ,TEST_SCHEME='NDW4' if use_v4 else 'NDW2'),check=True,timeout=50)
            for path in (folder/'db').glob('*.json'):
                assert not any(word in path.read_text() for word in ('test-user','demo-secret-string','demo-good-token','never-cache-wifi','digest','credential','V4Key',enc(fixture),'serverKey','sim=','X-NDMA-TKN'))
                assert os.stat(path).st_mode & 0o777 == 0o600
        try:
            compat = {'missing-start':1,'no-ndw2':0,'choose-ndw2':1,'reopen-ndw2':1,'restore-auto':3} if use_v4 else {}
            for stage in ['enroll',*compat,'cloud','account','outage','limit','token','revoked','forget']:
                rate_limited = stage == 'limit'
                cloud_block = stage == 'cloud'
                revoked = stage in ['revoked','forget']
                outages = dict(account=1,token=1,outage=2).get(stage,0)
                start=test_posts
                check(stage)
                if stage in compat: assert test_posts-start == compat[stage], (stage,"unexpected number of login requests")
                if stage=="token": assert test_posts-start==(5 if use_v4 else 2), "wrong attempt count in isolated check"
                assert outages == 0, 'transient failure was not retried'
            assert rate_hits == 1, "retried 429"
            assert attempts == 1, 'retried disabled credential'
            assert not issues, issues
            print("NDW4" if use_v4 else "NDW2", 'OK · no redirect, no cross-session cookies, no secrets in cache or wrong-server requests')
        finally:
            server.shutdown()
            if issues: print(issues)
            check('clean')
