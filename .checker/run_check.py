"""Network measurements and per-stage audit; default CLI has no publication."""
import argparse, concurrent.futures, hashlib, json, os, pathlib, subprocess, tempfile, time
import connection_check as connection
from share import parse, split_subscription

def ident(r):return hashlib.sha256(r['base'].encode()).hexdigest()[:16]

def config_valid(r,xray):
    fd,path=tempfile.mkstemp(suffix='.json')
    try:
        with os.fdopen(fd,'w') as f:json.dump({'log':{'loglevel':'none'},'outbounds':[connection.outbound(r,'test')]},f)
        return subprocess.run([xray,'run','-test','-c',path],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10).returncode==0
    except (OSError,ValueError,subprocess.TimeoutExpired):return False
    finally:os.unlink(path)

def measure(recs,fn,xray,base_port=46000,workers=12,chunk=48,interface=None,on_result=None):
    result={}
    def batch(part):
        cfg={'log':{'loglevel':'none'},'inbounds':[],'outbounds':[],'routing':{'rules':[]}}
        for i,r in enumerate(part):
            inbound=f'in{i}';outbound=f'out{i}'
            cfg['inbounds'].append({'tag':inbound,'listen':'127.0.0.1','port':base_port+i,'protocol':'socks','settings':{'udp':False}})
            ob=connection.outbound(r,outbound)
            if interface:ob['streamSettings']['sockopt']={'interface':interface}
            cfg['outbounds'].append(ob)
            cfg['routing']['rules'].append({'type':'field','inboundTag':[inbound],'outboundTag':outbound})
        fd,path=tempfile.mkstemp(suffix='.json')
        proc=None
        try:
            with os.fdopen(fd,'w') as f:json.dump(cfg,f)
            proc=subprocess.Popen([xray,'run','-c',path],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            time.sleep(.8)
            if proc.poll() is not None:
                if len(part)>1:
                    middle=len(part)//2;batch(part[:middle]);batch(part[middle:]);return
                values=[{'ok':False,'config_error':True}]
            else:
                with concurrent.futures.ThreadPoolExecutor(workers) as pool:
                    values=list(pool.map(fn,[base_port+i for i in range(len(part))]))
            for r,v in zip(part,values):
                result[r['base']]=v
                if on_result:on_result(r,v)
        finally:
            if proc is not None and proc.poll() is None:proc.terminate();proc.wait(timeout=5)
            os.unlink(path)
    for i in range(0,len(recs),chunk):
        batch(recs[i:i+chunk])
        print(json.dumps({'checked':len(result),'total':len(recs),'passed':sum(v['ok'] for v in result.values())}),flush=True)
    return result

def check(lines,xray,output,base_port=46000,interface=None,workers=24,require_sustained=False):
    os.umask(0o077)
    out=pathlib.Path(output);out.mkdir(parents=True,exist_ok=True)
    rejected={};recs=[];seen=set()
    for line in lines:
        r=parse(line)
        if not r:continue
        if r['base'] in seen:continue
        seen.add(r['base']);reason=connection.rejection(r)
        if reason:rejected[ident(r)]=reason
        else:recs.append(r)
    format_eligible=len(recs)
    with concurrent.futures.ThreadPoolExecutor(4) as pool:
        valid=list(pool.map(lambda r:config_valid(r,xray),recs))
    config_rejected=[ident(r) for r,good in zip(recs,valid) if not good]
    recs=[r for r,good in zip(recs,valid) if good]
    print(json.dumps({'format_eligible':format_eligible,'xray_config_valid':len(recs),'xray_config_rejected':len(config_rejected)}),flush=True)
    (out/'candidates.txt').write_text('\n'.join(r['base'] for r in recs)+'\n')
    def writer(file):
        def append(r,v):file.write(json.dumps({'id':ident(r),**v})+'\n');file.flush()
        return append
    with (out/'quick.jsonl').open('w') as f:
        quick=measure(recs,connection.quick,xray,base_port,workers,72,interface,writer(f))
    alive=[r for r in recs if quick[r['base']]['ok']]
    with (out/'quality.jsonl').open('w') as f:
        quality=measure(alive,lambda port:connection.quality(port,require_sustained),xray,base_port,min(workers,6),12,interface,writer(f))
    chosen=[(r,quality[r['base']]) for r in alive if quality[r['base']]['ok'] and connection.foreign_exit(quality[r['base']].get('cc'))]
    chosen.sort(key=lambda rv:(-rv[1]['passes'],rv[1]['download_ms']))
    keys=[{'uri':r['base'],'cc':v.get('cc',''),'ms':v['ms'],'passes':v['passes']} for r,v in chosen]
    (out/'payload.json').write_text(json.dumps({'keys':keys,'polymarket':[]}))
    (out/'working.txt').write_text('\n'.join(v['uri'] for v in keys)+('\n' if keys else ''))
    report={'raw_lines':len(lines),'unique_parsed':len(seen),'eligible':format_eligible,'config_valid':len(recs),
        'config_rejected':config_rejected,'format_rejections':rejected,
        'quick_pass':len(alive),'quality_pass':sum(v['ok'] for v in quality.values()),'publication_eligible':len(keys),
        'strict_3_of_3':sum(v['passes']==3 for _,v in chosen),'ids':[ident(r) for r,_ in chosen],
        'requires_sustained':require_sustained,
        'ru_exit_excluded':[ident(r) for r in alive if quality[r['base']].get('cc')=='RU'],
        'completed_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())}
    (out/'summary.json').write_text(json.dumps(report,indent=2));return chosen

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--input',action='append',required=True);ap.add_argument('--output',required=True)
    ap.add_argument('--xray',required=True);ap.add_argument('--base-port',type=int,default=46000)
    ap.add_argument('--interface');ap.add_argument('--workers',type=int,default=24)
    ap.add_argument('--sustained',action='store_true')
    a=ap.parse_args()
    if not 1<=a.workers<=32:ap.error('workers must be 1..32')
    lines=[l for name in a.input for l in split_subscription(pathlib.Path(name).read_text())]
    chosen=check(lines,a.xray,a.output,a.base_port,a.interface,a.workers,a.sustained)
    print('Publication eligible:',len(chosen),flush=True)

if __name__=='__main__':main()
