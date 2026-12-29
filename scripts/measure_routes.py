"""Run on a trusted monitoring machine. Input is local configuration only."""
import concurrent.futures, ipaddress, json, os, re, subprocess, sys, tempfile, time

AS = {4134:'163',4809:'CN2',4837:'4837',9929:'9929',58453:'CMI',58807:'CMIN2',9808:'9808'}

def identify(trace, target, reverse):
    hops = [line for line in trace.splitlines() if re.match(r'^\s*\d+\s+',line)]
    if not hops or target not in hops[-1].split():
        return None
    if '!' in hops[-1]:
        return None
    middle = hops[:-1]
    for hop in (middle if reverse else reversed(middle)):
        numbers = set(map(int, re.findall(r'\bAS(\d+)\b', hop)))
        if numbers.intersection(AS):
            return AS[next(iter(numbers))] if len(numbers) == 1 else None
    return None

def measure(job):
    node, key, direction, source, dest = job
    target = str(ipaddress.IPv4Address(dest))
    if not re.fullmatch(r'[A-Za-z0-9_][A-Za-z0-9_.-]*',source):
        raise ValueError("Invalid SSH alias")
    cmd = ['traceroute','-4','-n','-I','-A','-q','1','-w','1','-m','32',target]
    if source != 'local':
        cmd = ['ssh','-oBatchMode=yes','-oStrictHostKeyChecking=yes','-oConnectTimeout=8',source]+cmd
    try:
        for attempt in range(3 if direction==1 else 2):
            if attempt==2:
                # TCP to the same DNS endpoint as a last resort.
                pos=cmd.index('-I')
                cmd[pos:pos+1]=['-T','-p','53']
            trace = subprocess.check_output(cmd,timeout=40,text=True)
            name = identify(trace,target,direction==1)
            if name:
                return node,key,direction,dict(name=name,at=int(time.time()*1000))
            if not attempt:
                time.sleep(2)
        print(node,key,direction,'no confirmed transit',file=sys.stderr)
    except (OSError,subprocess.SubprocessError) as error:
        print(node,key,direction,type(error).__name__,file=sys.stderr)
    return node,key,direction,None

def main(config,out):
    with open(config) as f:
        cfg=json.load(f)
    jobs=[]
    data={}
    for node,vps in cfg['nodes'].items():
        data[node]={}
        for key,domestic in cfg['carriers'].items():
            if key not in ('1','2','3'): raise ValueError(key)
            data[node][key]=[None,None]
            for d,(a,b) in enumerate([(domestic,vps),(vps,domestic)]):
                if a.get('ssh') and b.get('ip'):
                    jobs.append((node,key,d,a['ssh'],b['ip']))
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        for node,key,d,result in pool.map(measure,jobs):
            data[node][key][d]=result
    with tempfile.NamedTemporaryFile(mode='w',dir=os.path.dirname(os.path.abspath(out)),delete=False) as f:
        json.dump(data,f)
    os.chmod(f.name,0o644)
    os.replace(f.name,out)

if __name__=='__main__':
    main(*sys.argv[1:])
