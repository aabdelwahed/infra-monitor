"""Conservative SSH behavior classification, not proof of an attack."""
from collections import defaultdict, deque
from datetime import timedelta
import json
from pathlib import Path

RULES = {
    'guess': (10, 300), 'critical_guess': (50, 600),
    'multi': (5, 600), 'invalid': (10, 1800),
    'distributed': (5, 600), 'root': (5, 600),
    'followed_success': (10, 1800), 'slow': (20, 14400),
}

_config = Path(__file__).with_name('security-rules.json')
if _config.exists():
    configured=json.loads(_config.read_text())
    if set(configured)-set(RULES): raise ValueError('Unknown security rule')
    for name, values in configured.items():
        if not isinstance(values,list) or len(values)!=2 or any(type(v) is not int or v<=0 for v in values): raise ValueError('Invalid rule: '+name)
        RULES[name]=tuple(values)

def peak(rows, seconds, distinct=None):
    window = deque(); counts = defaultdict(int); best = 0
    for r in rows:
        t = r['event_time']; window.append(r)
        if distinct: counts[r[distinct]] += 1
        while (t-window[0]['event_time']).total_seconds() > seconds:
            old = window.popleft()
            if distinct:
                counts[old[distinct]] -= 1
                if not counts[old[distinct]]: del counts[old[distinct]]
        best = max(best, len(counts) if distinct else len(window))
    return best

def classify(events, rules=None):
    rules = rules or RULES
    by_ip = defaultdict(list); by_user = defaultdict(list)
    for e in sorted(events, key=lambda e:e['event_time']):
        if not e.get('source_ip'): continue
        key = (e['hostname'], e['source_ip']); by_ip[key].append(e)
        if e['kind']=='FAILED_LOGIN' and e.get('username'):
            by_user[e['hostname'],e['username']].append(e)
    distributed = {}
    for key, rs in by_user.items():
        # Require at least 2 failures per source in the same rolling window.
        n, seconds = rules['distributed']; w=deque(); counts=defaultdict(int); sources=set()
        for r in rs:
            w.append(r); counts[r['source_ip']]+=1
            while (r['event_time']-w[0]['event_time']).total_seconds()>seconds:
                old=w.popleft(); counts[old['source_ip']]-=1
            if sum(v>=2 for v in counts.values())>=n:
                sources.update(ip for ip,v in counts.items() if v>=2)
        distributed[key]=sources
    result=[]
    levels={'Informational':0,'Low':1,'Medium':2,'High':3,'Critical':4}
    for (host,ip), rs in by_ip.items():
        failures=[r for r in rs if r['kind']=='FAILED_LOGIN']; successes=[r for r in rs if r['kind']=='SUCCESS_LOGIN']
        if not failures: continue
        users=defaultdict(list)
        for r in failures:
            if r.get('username'): users[r['username']].append(r)
        hits=[]
        def hit(label,risk,confidence,evidence,mitre=None):
            hits.append(dict(label=label,risk=risk,confidence=confidence,evidence=evidence,mitre=mitre))
        n,s=rules['critical_guess']; p=max((peak(x,s) for x in users.values()),default=0)
        if p>=n: hit('Suspected brute force','Critical','High',f'{p} same-account failures within {s//60} min','T1110.001')
        else:
            n,s=rules['guess']; p=max((peak(x,s) for x in users.values()),default=0)
            if p>=n: hit('Suspected brute force','High','High',f'{p} same-account failures within {s//60} min','T1110.001')
        named=[r for r in failures if r.get('username')]
        n,s=rules['multi']; p=peak(named,s,'username')
        if p>=n: hit('Suspected password spraying','Medium','Low',f'{p} distinct targeted usernames within {s//60} min; passwords unknown','T1110.003')
        n,s=rules['invalid']; p=peak([r for r in named if r.get('invalid_user')],s,'username')
        if p>=n: hit('Possible username enumeration','High','Medium',f'{p} distinct invalid usernames within {s//60} min')
        for u in users:
            if ip in distributed.get((host,u),set()): hit('Suspected distributed brute force','High','Medium',f'Multiple repeated sources targeted {u} in one window','T1110.001'); break
        n,s=rules['root']; p=peak(users.get('root',[]),s)
        if p>=n: hit('Repeated root login attempts','High','High',f'{p} root failures within {s//60} min')
        elif users.get('root'): hit('Root login attempt','Low','High','Observed failed login targeting root')
        n,s=rules['followed_success']; prior=defaultdict(deque); max_prior=0
        for r in rs:
            u=r.get('username')
            if not u: continue
            q=prior[u]; t=r['event_time']
            while q and (t-q[0]).total_seconds()>s: q.popleft()
            if r['kind']=='FAILED_LOGIN': q.append(t)
            elif r['kind']=='SUCCESS_LOGIN': max_prior=max(max_prior,len(q)); q.clear()
        if max_prior>=n: hit('Possible account compromise','Critical','Medium',f'Success after {max_prior} same-IP/account failures; investigate','T1078')
        n,s=rules['slow']
        if len(failures)>=n and (failures[-1]['event_time']-failures[0]['event_time']).total_seconds()>=s:
            hit('Possible low-and-slow activity','Medium','Low',f'{len(failures)} failures over at least {s//3600} hours')
        if not hits: hit('Repeated login failures' if len(failures)>1 else 'Isolated login failure','Low' if len(failures)>1 else 'Informational','High','Observed authentication failures; intent unknown')
        hits.sort(key=lambda h:levels[h['risk']],reverse=True)
        result.append(dict(hostname=host,source_ip=ip,failed=len(failures),successful=len(successes),targeted_users=sorted(users),first_seen=failures[0]['event_time'],last_seen=failures[-1]['event_time'],attack_type=hits[0]['label'],risk=hits[0]['risk'],confidence=hits[0]['confidence'],detections=hits,block_status='Not assessed'))
    return sorted(result,key=lambda x:(x['failed'],levels[x['risk']],x['last_seen']),reverse=True)
