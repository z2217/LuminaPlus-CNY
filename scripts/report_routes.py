"""Publish one local node's measured labels over HTTPS."""
import hashlib, hmac, json, pathlib, sys, tempfile, urllib.request
if "--offline" in sys.argv:
    from offline_routes import main
else:
    from measure_routes import main

config = pathlib.Path(sys.argv[1])
settings = json.loads(config.read_bytes())
with tempfile.TemporaryDirectory() as tmp:
    out = pathlib.Path(tmp) / 'data.json'
    main(config, out)
    body = out.read_bytes()
    signature = hmac.new(settings['secret'].encode(), body, hashlib.sha256).hexdigest()
    req = urllib.request.Request(settings['endpoint'], body, {'X-Signature': signature})
    with urllib.request.urlopen(req, timeout=20) as response:
        if response.status != 204:
            raise RuntimeError('Unexpected response')
