"""IPv4 return traces. No per-hop web requests or public trace uploads."""
import concurrent.futures as cf
import gzip
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import time
from collections import Counter
from measure_routes import AS

ROOT = Path(__file__).resolve().parent
SOURCES = {
    'asn.gz': 'https://iptoasn.com/data/ip2asn-v4-u32.tsv.gz',
    'geo.csv': 'https://raw.githubusercontent.com/sapics/ip-location-db/main/dbip-country/dbip-country-ipv4.csv',
}
CARRIERS = {'1':'ct', '2':'cu', '3':'cm'}
REGIONS = ('bj','sh','gd')
IP = ipaddress.IPv4Address


def update():
    for file,url in SOURCES.items():
        path = ROOT/file
        if path.exists() and time.time()-path.stat().st_mtime < 7*86400:
            continue
        tmp = path.with_suffix('.part')
        try:
            subprocess.run(['curl','-fsSL','--proto','=https','--max-time','90',url,'-o',str(tmp)],check=True)
            with (gzip.open if file.endswith('.gz') else open)(tmp,'rb') as f:
                if sum(1 for line in f)<200000:
                    raise ValueError('short database')
            os.replace(tmp,path)
        except (OSError,ValueError,EOFError,subprocess.SubprocessError):
            if not path.exists() or time.time()-path.stat().st_mtime > 35*86400:
                raise
            print('Refresh failed, using local',file,file=sys.stderr)


def lookup(addresses,geo):
    wanted = sorted({int(IP(ip)) for ip in addresses},reverse=True)
    result = {}
    with (open(ROOT/'geo.csv','rb') if geo else gzip.open(ROOT/'asn.gz')) as f:
        for line in f:
            if not wanted:
                break
            if geo:
                lo,hi,value=line.strip().split(b',')
                end=int.from_bytes(socket.inet_aton(hi.decode()),'big')
            else:
                lo,hi,value,_=line.split(b'\t',3)
                end=int(hi)
            while wanted and wanted[-1]<=end:
                n=wanted.pop()
                if n>=(int(IP(lo.decode())) if geo else int(lo)):
                    result[str(IP(n))]=value.decode() if geo else int(value)
    return result


def trace(job):
    region,key,proto,dst=job
    mode=['-I'] if proto=='icmp' else ['-T' if proto=='tcp' else '-U','-p','80']
    cmd=['traceroute','-4','-n',*mode,'-q','3','-N','12','-w','1.5','-m','32',dst,'1400']
    try:
        text=subprocess.check_output(cmd,timeout=32,text=True)
    except (OSError,subprocess.SubprocessError):
        text=''
    return [region,key,proto,dst,text]


def parse(text,dst):
    hops=[]
    for line in text.splitlines():
        m=re.match(r'^\s*(\d+)\s+',line)
        if not m:
            continue
        ips=list(dict.fromkeys(re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b',line)))
        if dst in ips:
            return hops,'!' not in line
        hops.append([int(m[1]),ips])
    return hops,False


def identify(hops,asn,geo):
    # Use observed backbone hops near the first mainland IP, not the endpoint.
    path=[]
    for ttl,ips in hops:
        numbers=set()
        countries=set()
        for ip in ips:
            if not IP(ip).is_global:
                continue
            numbers.add(4809 if ip.startswith('59.43.') else asn.get(ip,0))
            countries.add(geo.get(ip))
        if numbers:
            path.append((ttl,numbers,'CN' in countries))
    entry=next((i for i,x in enumerate(path) if x[2]),None)
    if entry is None:
        return None
    # Same-family international and domestic handoffs often span several hops.
    family={4134:'ct',4809:'ct',23764:'ct',4837:'cu',9929:'cu',10099:'cu',
            58453:'cm',58807:'cm',9808:'cm'}
    seen=set()
    for _,numbers,_ in path[max(0,entry-2):]:
        nets=numbers & family.keys()
        if not nets:
            continue
        if len({family[n] for n in nets})>1:
            return None
        if seen and family[next(iter(seen))]!=family[next(iter(nets))]:
            break
        seen.update(nets)
    for num in [4809,9929,58807,58453,4134,4837,9808]:
        if num in seen:
            return AS[num]
    return None


def consensus(rows):
    # Each region gets one vote. Conflicting protocols invalidate that region.
    votes=[]
    for region in REGIONS:
        values={name for r,name in rows if r==region and name}
        if len(values)==1:
            votes.extend(values)
    counts=Counter(votes)
    return next((name for name,n in counts.items() if n>=2),None)


def main(config,out):
    os.umask(0o077)
    cfg=json.loads(Path(config).read_bytes())
    (node,)=cfg['nodes']
    if '--replay' in sys.argv:
        traces=json.loads((ROOT/'last-traces.json').read_bytes())
    else:
        update()
        jobs=[]
        for region in REGIONS:
            for key,carrier in CARRIERS.items():
                try:
                    dst=socket.gethostbyname(f'{region}-{carrier}-v4.ip.zstaticcdn.com')
                except OSError:
                    continue
                if IP(dst).is_global:
                    jobs.extend((region,key,proto,dst) for proto in ('tcp','udp'))
        with cf.ThreadPoolExecutor(3) as pool:
            traces=list(pool.map(trace,jobs))
            reached={(r,k) for r,k,p,dst,t in traces if parse(t,dst)[1]}
            fallback=[(r,k,'icmp',dst) for r,k,p,dst in jobs if p=='tcp' and (r,k) not in reached]
            traces.extend(pool.map(trace,fallback))
        tmp=ROOT/'traces.tmp'
        tmp.write_text(json.dumps(traces))
        os.replace(tmp,ROOT/'last-traces.json')
    parsed=[(r,k,p,*parse(text,dst)) for r,k,p,dst,text in traces]
    ips={ip for _,_,_,hops,_ in parsed for _,addrs in hops for ip in addrs}
    asn,geo=lookup(ips,False),lookup(ips,True)
    rows={key:[] for key in CARRIERS}
    for r,k,p,hops,ok in parsed:
        name=identify(hops,asn,geo) if ok else None
        rows[k].append((r,name))
        if '--debug' in sys.argv:
            print(r,k,p,ok,name,[(ttl,[(asn.get(ip),geo.get(ip),ip.startswith('59.43.')) for ip in addrs]) for ttl,addrs in hops if addrs])
    data={}
    for k,samples in rows.items():
        name=consensus(samples)
        print(k,[n or '-' for _,n in samples],name,flush=True)
        data[k]=[None,dict(name=name,at=int(time.time()*1000)) if name else None]
    if '--replay' not in sys.argv:
        Path(out).write_text(json.dumps({node:data}))

if __name__=='__main__':
    main(*sys.argv[1:3])
