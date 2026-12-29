from pathlib import Path
import json, gzip, ipaddress, subprocess, concurrent.futures, time, hmac, urllib.request, os
from icmp import c, dll, probe
from measure_routes import AS

opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
root = Path(__file__).resolve().parent
def trace(dst):
    handle = c.c_void_p(dll.IcmpCreateFile())
    hops = []
    try:
        for ttl in range(1,33):
            ip,status = probe(handle,src,dst,ttl)
            for _ in range(2):
                if status != 11010 or ttl>16:
                    break
                time.sleep(0.15)
                ip,status = probe(handle,src,dst,ttl)
            if status == 0 and ip == dst:
                return hops, True
            if status == 11013:
                hops.append((ttl,ip))
        return hops, False
    finally:
        dll.IcmpCloseHandle(handle)

def classify(result,lookup):
    hops,reached = result


    if not reached or (1,gateway) not in hops:
        return None
    first = next(((ttl,ip) for ttl,ip in hops if ipaddress.ip_address(ip).is_global),None)
    if not first or first[0]>5 or lookup.get(first[1])!=4134:
        return None
    for ttl,ip in reversed(hops):
        if ttl<=5:
            break
        number=lookup.get(ip)
        if not number and ipaddress.ip_address(ip).is_global:
            return None
        if number in AS:
            return AS[number]
    return None

def resolve(traces):
    wanted = {int(ipaddress.ip_address(ip)):ip for hops,_ in traces for _,ip in hops}
    todo = sorted(wanted,reverse=True)
    result = {}
    with gzip.open(root/'asn.gz') as f:
        for line in f:
            lo,hi,num,_ = line.split(b'\t',3)
            end = int(hi)
            while todo and todo[-1]<=end:
                item = todo.pop()
                if item>=int(lo):
                    result[wanted[item]]=int(num)
            if not todo:
                break
    for ip,a in list(result.items()):
        if a or not ipaddress.ip_address(ip).is_global or ip in targets.values():
            continue
        try:
            with opener.open('https://stat.ripe.net/data/whois/data.json?resource='+ip,timeout=6) as r:
                rows=json.load(r)['data']['irr_records']
            origins={int(str(x['value']).upper().removeprefix('AS')) for row in rows for x in row if x['key']=='origin'}
            if len(origins)==1:
                result[ip]=origins.pop()
        except (OSError,KeyError,TypeError,ValueError):
            pass
    return result

if __name__=='__main__':
    from datetime import datetime, timedelta, timezone
    zone=timezone(timedelta(hours=8))
    last=root/'last.json'
    if last.exists():
        record=json.loads(last.read_bytes())
        if (datetime.fromtimestamp(record['at']/1000,zone).date()==datetime.now(zone).date()
                and any(record['results'].values())):
            raise SystemExit(0)
    # Periodic fallback for sessions spanning midnight. Skip locked/idle desktops.
    user32=c.WinDLL("user32")
    info=(c.c_uint32*2)(8,0)
    user32.OpenInputDesktop.restype=c.c_void_p
    desktop=user32.OpenInputDesktop(0,False,0x0100)
    if not desktop:
        raise SystemExit(0)
    user32.CloseDesktop(c.c_void_p(desktop))
    if not user32.GetLastInputInfo(c.byref(info)):
        raise SystemExit(0)
    if (c.windll.kernel32.GetTickCount()-info[1]) % (2**32)>900000:
        raise SystemExit(0)
    settings=json.loads((root/'config.json').read_bytes())
    gateway=settings['gateway']
    src=subprocess.check_output(['powershell.exe','-NoProfile','-NonInteractive','-Command',
        'Get-NetIPConfiguration | Where-Object {$_.IPv4DefaultGateway.NextHop -eq "' + str(ipaddress.IPv4Address(gateway)) + '"} | ForEach-Object {$_.IPv4Address.IPAddress} | Select-Object -First 1'],text=True).strip()
    ipaddress.IPv4Address(src)
    if time.time()-(root/'asn.gz').stat().st_mtime > 604800:
        try:
            with opener.open('https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz',timeout=45) as r:
                blob=r.read()
            if len(gzip.decompress(blob))>10000000:
                (root/'new.gz').write_bytes(blob)
                os.replace(root/'new.gz',root/'asn.gz')
        except (OSError,EOFError):
            pass
    if time.time()-(root/'asn.gz').stat().st_mtime>2592000:
        raise RuntimeError('Stale ASN database')
    targets=json.loads((root/'targets.json').read_bytes())
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        traces=list(pool.map(trace,targets.values()))
        labels={}
        for attempt in range(2):
            lookup=resolve(traces)
            for node,result in zip(targets,traces):
                if not labels.get(node):
                    labels[node]=classify(result,lookup)
            if attempt or all(labels.values()):
                break
            time.sleep(3)
            traces=list(pool.map(lambda n:trace(targets[n]) if not labels[n] else ([],False),targets))
    if not any(labels.values()):
        raise RuntimeError('No verified home route')
    if settings.get('secret'):
        now=int(time.time()*1000)
        body=json.dumps(dict(at=now,results=labels)).encode()
        sig=hmac.digest(settings['secret'].encode(),body,'sha256').hex()
        req=urllib.request.Request(settings['endpoint'],body,{'X-Home':sig})
        with opener.open(req,timeout=20) as resp:
            if resp.status!=204:
                raise RuntimeError(resp.status)
        tmp=root/'last.tmp'
        tmp.write_bytes(body)
        os.replace(tmp,last)

