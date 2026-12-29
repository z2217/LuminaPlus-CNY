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
            (node, row), = json.loads(body).items()
            digest = hmac.new(keys[node].encode(), body, hashlib.sha256).hexdigest()
            if not hmac.compare_digest(digest, self.headers.get('X-Signature','')):
                raise ValueError()
            data = json.loads(out.read_bytes()) if out.exists() else {}
            current = data.setdefault(node, {})
            now = time.time()*1000
            for key in '123':
                pair = current.setdefault(key, [None, None])
                for i, value in enumerate(row[key]):
                    if value is None:
                        if i == 1:
                            pair[i] = None
                        continue
                    at, name = value['at'], value['name']
                    if type(at) != int or not now-300000 < at <= now+30000 or name not in AS.values():
                        raise ValueError()
                    if not pair[i] or pair[i]['at'] < at:
                        pair[i] = dict(name=name, at=at)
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
