"""One loopback-only fake RCI. Run via network-test.sh."""
import http.server, json,sys,subprocess,threading

routes={
    'version':{'model':'TestRouter','title':'5.2'},
    'system':{'uptime':'89016','memory':'4/6','cpuload':18},
    'interface':{'Wireguard0':{'type':'Wireguard','connected':'yes','state':'up','wireguard':{'peer':[{'online':True,'enabled':True}]}}},
    'ip/hotspot':{'host':[{'name':'Laptop','active':True}]},
    'ipv6/route':{'route6':[{'destination':'fd45:17::/64','interface':'Bridge0'}]},
    'ipv6/subnets':{'subnet':{'Default':{'interface':'Bridge0','prefixes':{'prefix':[{'prefix':'fd45:17::/64'}]}}}},
    'ipv6/prefixes':{'prefix':[{'prefix':'fd45:17::/64'}]},
    'internet/status':{'internet':True}
}
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path=='/':
            self.send_response(200)
            self.send_header('Content-Type','text/html')
            self.send_header('Set-Cookie','simulated=1; HttpOnly; Path=/; SameSite=Strict')
            self.end_headers()
            self.wfile.write(b'<html>Ready</html>')
            return
        if self.headers.get('Cookie') != 'simulated=1':
            self.send_error(401)
            return
        item=routes.get(self.path.removeprefix('/rci/show/'))
        if not item or not self.path.startswith('/rci/show/'):
            self.send_error(404)
            return
        data=json.dumps(item).encode()
        self.send_response(200)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)

with http.server.HTTPServer(('127.0.0.1',0),Handler) as server:
    threading.Thread(target=server.serve_forever,daemon=True).start()
    try:
        subprocess.run([sys.argv[1],f'http://127.0.0.1:{server.server_port}'],check=True,timeout=45)
    finally:
        server.shutdown()
