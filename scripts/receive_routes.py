"""Loopback receiver behind an HTTPS reverse proxy. Only publish fresh labels."""
import hashlib, hmac, json, os, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from measure_routes import AS

keys = json.loads(Path(sys.argv[1]).read_bytes())
out = Path(sys.argv[2])

class Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            size = int(self.headers['Content-Length'])
            if self.path != '/route-report' or not 0 < size <= 2048:
                raise ValueError()
            body = self.rfile.read(size)
            now = time.time()*1000
            data = json.loads(out.read_bytes()) if out.exists() else {}
            if 'X-Home' in self.headers:
                secret = Path(sys.argv[1]).with_name('home.key').read_bytes()
                if not hmac.compare_digest(hmac.digest(secret,body,'sha256').hex(),self.headers['X-Home']):
                    raise ValueError()
                payload = json.loads(body)
                at = payload['at']
                if type(at) != int or not now-300000 < at <= now+30000:
                    raise ValueError()
                for node,name in payload['results'].items():
                    if node not in keys or (name is not None and name not in AS.values()):
                        raise ValueError()
                    pair = data.setdefault(node,{}).setdefault('1',[None,None])
                    if not pair[0] or pair[0]['at'] < at:
                        pair[0] = dict(name=name,at=at) if name else None
            else:
                (node, row), = json.loads(body).items()
                digest = hmac.new(keys[node].encode(), body, hashlib.sha256).hexdigest()
                if not hmac.compare_digest(digest, self.headers.get('X-Signature','')):
                    raise ValueError()
                current = data.setdefault(node, {})
                for key in '123':
                    pair = current.setdefault(key, [None, None])
                    value = row[key][1]
                    if value is None:
                        pair[1] = None
                        continue
                    at, name = value['at'], value['name']
                    if type(at) != int or not now-300000 < at <= now+30000 or name not in AS.values():
                        raise ValueError()
                    if not pair[1] or pair[1]['at'] < at:
                        pair[1] = dict(name=name, at=at)
            for record in data.values():
                for pair in record.values():
                    for i,v in enumerate(pair):
                        if v and now-v['at'] >= 9 * 3600000:
                            pair[i] = None
        except (KeyError, AttributeError, IndexError, ValueError, TypeError, RecursionError):
            self.send_error(400)
            return
        tmp = out.with_suffix('.tmp')
        tmp.write_text(json.dumps(data))
        os.replace(tmp, out)
        self.send_response(204)
        self.end_headers()

HTTPServer(('127.0.0.1',18749), Handler).serve_forever()
