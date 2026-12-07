"""Shared, protocol-aware checks. No publication or notification side effects."""
import ipaddress
import json
import os
import re
import subprocess
from urllib.parse import unquote

FPS = {'chrome','firefox','safari','ios','android','edge','360','qq','random','randomized'}
NETWORKS = {'tcp','raw','ws','websocket','grpc','xhttp','splithttp','httpupgrade'}

def rejection(r):
    if not r or r.get('scheme') not in ('vless','trojan'):return 'unsupported-protocol'
    if not r.get('host') or not r.get('port') or not 1 <= r['port'] <= 65535:return 'invalid-endpoint'
    try:
        ip=ipaddress.ip_address(r['host'])
        if not ip.is_global:return 'non-public-address'
    except ValueError:
        if '.' not in r['host'] or any(c.isspace() for c in r['host']):return 'invalid-host'
    if not r.get('user'):return 'missing-credential'
    if r['scheme']=='vless' and not re.fullmatch(r'[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}',r['user']):return 'invalid-uuid'
    q=r['q'];security=(q.get('security') or ('tls' if r['scheme']=='trojan' else 'none')).lower()
    if security not in ('none','tls','reality'):return 'unsupported-security'
    if (q.get('type') or 'tcp').lower() not in NETWORKS:return 'unsupported-transport'
    if security=='reality':
        if not re.fullmatch(r'[A-Za-z0-9_-]{43}=?',q.get('pbk') or q.get('publicKey','')):return 'invalid-reality-key'
        if not re.fullmatch(r'(?:[a-fA-F0-9]{2}){0,8}',q.get('sid') or q.get('shortId','')):return 'invalid-short-id'
    return None

def outbound(r,tag):
    q=r['q'];net=(q.get('type') or 'tcp').lower()
    net={'tcp':'raw','websocket':'ws','splithttp':'xhttp'}.get(net,net)
    sec=(q.get('security') or ('tls' if r['scheme']=='trojan' else 'none')).lower()
    ss={'network':net,'security':sec}
    fp=(q.get('fp') or 'chrome').lower();fp=fp if fp in FPS else 'chrome'
    sni=q.get('sni') or q.get('serverName') or ''
    if sec=='reality':
        ss['realitySettings']={'serverName':sni,'fingerprint':fp,'publicKey':q.get('pbk') or q.get('publicKey',''),
            'shortId':q.get('sid') or q.get('shortId',''),'spiderX':q.get('spx','/')}
    elif sec=='tls':
        ss['tlsSettings']={'serverName':sni or r['host'],'fingerprint':fp}
        if q.get('alpn'):ss['tlsSettings']['alpn']=q['alpn'].split(',')
        if str(q.get('allowInsecure',q.get('insecure',''))).lower() in ('true','1'):
            ss['tlsSettings']['allowInsecure']=True
    if net=='ws':ss['wsSettings']={'path':q.get('path','/'),'headers':{'Host':q.get('host','')}}
    elif net=='httpupgrade':ss['httpupgradeSettings']={'path':q.get('path','/'),'host':q.get('host','')}
    elif net=='grpc':
        ss['grpcSettings']={'serviceName':q.get('serviceName',''),'multiMode':q.get('mode')=='multi'}
        if q.get('authority'):ss['grpcSettings']['authority']=q['authority']
    elif net=='xhttp':
        ss['xhttpSettings']={'path':q.get('path','/'),'host':q.get('host',''),'mode':q.get('mode','auto')}
        if q.get('extra'):
            try:ss['xhttpSettings']['extra']=json.loads(q['extra'])
            except ValueError:pass
    if r['scheme']=='trojan':
        settings={'servers':[{'address':r['host'],'port':r['port'],'password':r['user']}]}
    else:
        user={'id':r['user'],'encryption':q.get('encryption') or 'none'}
        if net=='raw' and q.get('flow'):user['flow']=q['flow']
        settings={'vnext':[{'address':r['host'],'port':r['port'],'users':[user]}]}
    return {'tag':tag,'protocol':r['scheme'],'settings':settings,'streamSettings':ss}

def request(port,url,expected=200,size=0,timeout=20,body=False,rate=None):
    command=['curl','-sS','--noproxy','','--socks5-hostname',f'127.0.0.1:{port}',
        '--connect-timeout','10','--max-time',str(timeout),'--speed-time','8','--speed-limit','1024']
    command += ['-w','\n%{http_code} %{size_download} %{time_total} %{speed_download}']
    if rate:command += ['--limit-rate',str(rate)]
    if not body:command += ['-o',os.devnull]
    try:
        p=subprocess.run(command+[url],capture_output=True,text=True,timeout=timeout+3)
        content,_,metrics=p.stdout.rpartition('\n')
        status,n,seconds,speed=metrics.split()
        error_kind=('stall' if 'too slow' in p.stderr.lower() else 'deadline' if p.returncode==28 and float(seconds)>=timeout-.5 else 'connect_timeout' if p.returncode==28 else 'transfer_error' if p.returncode else '')
        return {'ok':p.returncode==0 and int(status)==expected and float(n)>=size,'exit':p.returncode,'error_kind':error_kind,
            'http':int(status),'bytes':int(float(n)),'seconds':float(seconds),'speed':float(speed),
            **({'body':content} if body else {})}
    except (OSError,ValueError,subprocess.TimeoutExpired):return {'ok':False,'exit':-1,'http':0,'bytes':0,'seconds':timeout}

def quick(port):
    tests=[]
    for url,expected in [('https://www.gstatic.com/generate_204',204),('https://www.cloudflare.com/cdn-cgi/trace',200)]:
        tests.append(request(port,url,expected,timeout=8))
        if tests[-1]['ok']:break
    good=next((v for v in tests if v['ok']),None)
    return {'ok':bool(good),'ms':max(1,int(good['seconds']*1000)) if good else None,'tests':tests}

def quality(port,require_sustained=False):
    tests=[]
    for i in range(3):
        value=request(port,f'https://speed.cloudflare.com/__down?bytes=1048576&round={i}',size=1048576,timeout=25)
        value['source']='cloudflare'
        if not value['ok']:
            backup=request(port,'https://proof.ovh.net/files/1Mb.dat',size=1048576,timeout=25)
            backup['source']='ovh';backup['first_source_attempt']=value;value=backup
        tests.append(value)
    passed=[v for v in tests if v['ok']]
    trace=request(port,'https://www.cloudflare.com/cdn-cgi/trace',body=True,timeout=12)
    cc=next((l[4:].strip() for l in trace.get('body','').splitlines() if l.startswith('loc=')),'')
    instagram=request(port,'https://www.instagram.com/',timeout=12)
    value={'ok':len(passed)>=2,'passes':len(passed),'strict_ok':len(passed)==3,'cc':cc,
        'ms':int(min((v['seconds'] for v in passed),default=25)*1000),
        'download_ms':int(sum(v['seconds'] for v in passed)/max(1,len(passed))*1000),
        'downloads':tests,'instagram':{k:v for k,v in instagram.items() if k!='body'}}
    if require_sustained and value['ok']:
        value['sustained']=sustained(port,rate=131072,timeout=100)
        value['ok']=value['sustained']['ok']
    return value

def sustained(port,rate=65536,timeout=180):
    def active_window(v):
        v['fully_downloaded']=v['ok']
        if not v['ok'] and v.get('error_kind')=='deadline' and v.get('http')==200 and v.get('seconds',0)>=60 and v.get('bytes',0)>=2097152:
            v['ok']=True;v['window_pass']=True
        return v
    first=active_window(request(port,'https://speed.cloudflare.com/__down?bytes=8388608',size=8388608,timeout=timeout,rate=rate))
    first['source']='cloudflare'
    if first['ok']:return first
    backup=active_window(request(port,'https://proof.ovh.net/files/10Mb.dat',size=10485760,timeout=timeout,rate=rate))
    backup['source']='ovh';backup['first_source_attempt']=first
    return backup
