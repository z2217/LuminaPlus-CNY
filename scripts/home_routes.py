from pathlib import Path
import sys, json, gzip, ipaddress, subprocess, concurrent.futures, time, hmac, urllib.request, os
from icmp import c, dll, probe
from measure_routes import AS

opener=urllib.request.build_opener(urllib.request.ProxyHandler({}))
root = Path(__file__).resolve().parent
def trace_staggered(job):
    index,dst=job
    time.sleep(index % 3 * 0.55)
    return trace(dst)


def trace(dst):
    """Keep each completed path separate, including any same-run retries."""
    handle = c.c_void_p(dll.IcmpCreateFile())
    hops = {}
    try:
        for ttl in range(1,33):
            ip,status = probe(handle,src,dst,ttl)
            if status == 0 and ip == dst:
                if hops.get(1) != gateway:
                    return [], False
                # Recover access evidence and holes near the international handoff.
                gaps = [n for n in range(4,min(17,ttl)) if n not in hops]
                for n in gaps:
                    if n == 5 and 4 in hops:
                        continue
                    addr,code = probe(handle,src,dst,n)
                    if code == 11013 and addr != dst:
                        hops[n] = addr
                return sorted(hops.items()), True
            if status == 11013:
                hops[ttl] = ip
        return sorted(hops.items()), False
    finally:
        dll.IcmpCloseHandle(handle)


def backbone(ip,lookup):
    # CN2 infrastructure addresses are often absent from public BGP tables.
    if ip.startswith('59.43.'):
        return 'CN2'
    return AS.get(lookup.get(ip))


def decide(samples,lookup,gateway):
    paths=[]
    access=False
    for hops,reached in samples:
        if not reached or (1,gateway) not in map(tuple,hops):
            continue
        early=[lookup.get(ip) for ttl,ip in hops
               if ttl<=5 and ipaddress.ip_address(ip).is_global]
        if early:
            if early[0]!=4134:
                return None
            access=True
        observed=[]
        for ttl,ip in hops:
            if ttl<=5:
                continue
            label=backbone(ip,lookup)
            if label and (not observed or observed[-1]!=label):
                observed.append(label)
        paths.append(observed)
    if not access:
        return None
    # One vote per complete trace. A single positive CN2 observation
    # prevents two incomplete 163 paths from overwriting a previous CN2.
    votes=[]
    for path in paths:
        if not path:
            continue
        # A handoff back to AS4134 does not erase a measured CN2 segment.
        # Only combine contiguous labels from the final Telecom section.
        vote=path[-1]
        for segment in reversed(path):
            if segment not in ('163','CN2'):
                break
            if segment=='CN2':
                vote='CN2'
                break
        votes.append(vote)
    for name in sorted(set(votes)):
        if votes.count(name)<2 or votes.count(name)*2<=len(votes):
            continue
        if name=='163' and any('CN2' in path for path in paths):
            return None
        return name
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
    return result

if __name__=='__main__':
    from datetime import datetime, timedelta, timezone
    zone=timezone(timedelta(hours=8))
    last=root/'last.json'
    if last.exists() and "--measure-now" not in sys.argv:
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
    if "--measure-now" not in sys.argv and (c.windll.kernel32.GetTickCount()-info[1]) % (2**32)>900000:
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
    samples={node:[] for node in targets}
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for cycle in range(3):
            if cycle:
                time.sleep(3)
            for node,result in zip(targets,pool.map(trace_staggered,enumerate(targets.values()))):
                samples[node].append(result)
    # Rate-limited access routers can hide the carrier for a whole batch.
    # Run a separate complete path to that same target, never borrow another node.
    for node,series in samples.items():
        if not any(ok and any(t<=5 and ipaddress.ip_address(ip).is_global
                              for t,ip in hops) for hops,ok in series):
            time.sleep(2)
            series.append(trace(targets[node]))
    lookup=resolve([result for series in samples.values() for result in series])
    labels={node:decide(series,lookup,gateway) for node,series in samples.items()}
    evidence={'at':int(time.time()*1000),'samples':samples,'asn':lookup,'labels':labels}
    tmp=root/'home-traces.tmp'
    tmp.write_text(json.dumps(evidence))
    os.replace(tmp,root/'home-traces.json')
    if '--dry-run' in sys.argv:
        print(list(labels.values()))
        raise SystemExit(0)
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
