import os, secrets, json, ipaddress
from collections import Counter
from contextlib import closing
from datetime import datetime, timezone, timedelta
from typing import Literal, Optional
import psycopg2
from psycopg2.extras import execute_values, RealDictCursor, Json
from fastapi import APIRouter, Header, HTTPException, Depends, Query
from pydantic import BaseModel, Field
from security_rules import classify, RULES

router=APIRouter(prefix='/api/security', tags=['security'])
def db():
    return psycopg2.connect(host='db', dbname=os.environ['POSTGRES_DB'],user=os.environ['POSTGRES_USER'],password=os.environ['POSTGRES_PASSWORD'],connect_timeout=5)
def verify(x_api_key: str=Header(default='')):
    if not secrets.compare_digest(x_api_key,os.environ['API_KEY']): raise HTTPException(401,'Invalid API key')
def init_schema():
    with closing(db()) as c, c, c.cursor() as cur:
        cur.execute('''CREATE TABLE IF NOT EXISTS security_ssh_events (
          hostname text NOT NULL, event_id text NOT NULL, event_time timestamptz NOT NULL,
          kind text NOT NULL, username text, source_ip inet, method text, invalid_user boolean NOT NULL,
          raw text NOT NULL, PRIMARY KEY(hostname,event_id));
        CREATE INDEX IF NOT EXISTS security_ssh_time ON security_ssh_events(hostname,event_time DESC);
        CREATE INDEX IF NOT EXISTS security_ssh_global_time ON security_ssh_events(event_time DESC);
        CREATE TABLE IF NOT EXISTS security_sudo_events (
          hostname text NOT NULL, event_id text NOT NULL, event_time timestamptz NOT NULL,
          kind text NOT NULL, username text, target_user text, tty text, working_dir text, command text,
          raw text NOT NULL, PRIMARY KEY(hostname,event_id));
        CREATE INDEX IF NOT EXISTS security_sudo_time ON security_sudo_events(hostname,event_time DESC);
        CREATE INDEX IF NOT EXISTS security_sudo_global_time ON security_sudo_events(event_time DESC);
        CREATE TABLE IF NOT EXISTS security_session_snapshots (
          hostname text PRIMARY KEY, collected_at timestamptz NOT NULL, sessions jsonb NOT NULL);
        CREATE TABLE IF NOT EXISTS security_session_history (
          hostname text NOT NULL, session_key text NOT NULL, first_observed timestamptz NOT NULL,
          last_observed timestamptz NOT NULL, ended_observed timestamptz, details jsonb NOT NULL,
          PRIMARY KEY(hostname,session_key));
        CREATE INDEX IF NOT EXISTS security_session_history_time ON security_session_history(hostname,last_observed DESC);
        CREATE TABLE IF NOT EXISTS security_collection_status (
          hostname text PRIMARY KEY, last_success timestamptz NOT NULL, journal_status text NOT NULL, session_status text NOT NULL);
        ''')
class Event(BaseModel):
    event_id: str=Field(min_length=1,max_length=1024)
    event_time: datetime
    kind: str=Field(max_length=40)
    username: Optional[str]=Field(default=None,max_length=255)
    source_ip: Optional[str]=Field(default=None,max_length=64)
    method: Optional[str]=Field(default=None,max_length=80)
    invalid_user: bool=False
    target_user: Optional[str]=Field(default=None,max_length=255)
    tty: Optional[str]=Field(default=None,max_length=255)
    working_dir: Optional[str]=Field(default=None,max_length=4096)
    command: Optional[str]=Field(default=None,max_length=8192)
    raw: str=Field(max_length=16384)
class Session(BaseModel):
    session_key: str=Field(max_length=512)
    session_id: str=Field(max_length=128)
    username: str=Field(max_length=255)
    tty: str=Field(max_length=255)
    source: str=Field(max_length=255)
    login_type: str=Field(max_length=50)
    started: str=Field(max_length=255)
    status: str=Field(max_length=50)
    idle: str=Field(max_length=50)
class Batch(BaseModel):
    hostname: str=Field(min_length=1,max_length=255)
    ssh: list[Event]=Field(default_factory=list,max_length=500)
    sudo: list[Event]=Field(default_factory=list,max_length=500)
    sessions: Optional[list[Session]]=Field(default=None,max_length=1000)
    journal_status: Optional[Literal['ok','failed']]=None
    session_status: Optional[Literal['ok','failed']]=None

@router.post('/ingest',dependencies=[Depends(verify)])
def ingest(b:Batch):
    now=datetime.now(timezone.utc)
    for e in b.ssh+b.sudo:
        if e.event_time.tzinfo is None: raise HTTPException(422,'Timezone required')
    for e in b.ssh:
        if e.kind not in ('FAILED_LOGIN','SUCCESS_LOGIN'): raise HTTPException(422,'Unknown SSH event')
        if e.source_ip:
            try: ipaddress.ip_address(e.source_ip)
            except ValueError: raise HTTPException(422,'Invalid source address')
    with closing(db()) as c,c,c.cursor() as cur:
        if b.ssh: execute_values(cur,'''INSERT INTO security_ssh_events (hostname,event_id,event_time,kind,username,source_ip,method,invalid_user,raw) VALUES %s ON CONFLICT DO NOTHING''',[(b.hostname,e.event_id,e.event_time,e.kind,e.username,e.source_ip,e.method,e.invalid_user,e.raw) for e in b.ssh])
        if b.sudo: execute_values(cur,'''INSERT INTO security_sudo_events (hostname,event_id,event_time,kind,username,target_user,tty,working_dir,command,raw) VALUES %s ON CONFLICT DO NOTHING''',[(b.hostname,e.event_id,e.event_time,e.kind,e.username,e.target_user,e.tty,e.working_dir,e.command,e.raw) for e in b.sudo])
        if b.sessions is not None:
            # Lock per host so snapshots/history remain consistent.
            cur.execute('SELECT pg_advisory_xact_lock(hashtext(%s))',(b.hostname,))
            ss=[(s.model_dump() if hasattr(s,"model_dump") else s.dict()) for s in b.sessions]; keys=[s['session_key'] for s in ss]
            if len(keys)!=len(set(keys)): raise HTTPException(422,'Duplicate session key')
            cur.execute('''INSERT INTO security_session_snapshots VALUES (%s,%s,%s) ON CONFLICT(hostname) DO UPDATE SET collected_at=excluded.collected_at,sessions=excluded.sessions''',(b.hostname,now,Json(ss)))
            cur.execute('''UPDATE security_session_history SET ended_observed=%s WHERE hostname=%s AND ended_observed IS NULL AND NOT(session_key=ANY(%s::text[]))''',(now,b.hostname,keys))
            if ss: execute_values(cur,'''INSERT INTO security_session_history(hostname,session_key,first_observed,last_observed,details) VALUES %s ON CONFLICT(hostname,session_key) DO UPDATE SET last_observed=excluded.last_observed,ended_observed=NULL,details=excluded.details''',[(b.hostname,s['session_key'],now,now,Json(s)) for s in ss])
        if b.journal_status is not None and b.session_status is not None:
            cur.execute('''INSERT INTO security_collection_status VALUES (%s,%s,%s,%s) ON CONFLICT(hostname) DO UPDATE SET last_success=excluded.last_success,journal_status=excluded.journal_status,session_status=excluded.session_status''',(b.hostname,now,b.journal_status,b.session_status))
    return {'status':'ok'}

def rows(cur): return [dict(r) for r in cur.fetchall()]
def read_events(cur,table,host,since,limit):
    # Table names are internal constants only.
    cur.execute(f'SELECT * FROM {table} WHERE event_time >= %s AND (%s IS NULL OR hostname=%s) ORDER BY event_time DESC, event_id DESC LIMIT %s',(since,host,host,limit+1))
    rs=rows(cur); return rs[:limit],len(rs)>limit

def read_sessions(cur,host,now):
    cur.execute('SELECT s.*, c.session_status FROM security_session_snapshots s LEFT JOIN security_collection_status c USING(hostname) WHERE (%s IS NULL OR s.hostname=%s) ORDER BY s.hostname',(host,host)); result=[]
    for r in rows(cur):
        stale=(now-r['collected_at']).total_seconds()>180 or r['session_status']!='ok'
        result.append(dict(hostname=r['hostname'],collected_at=r['collected_at'],stale=stale,sessions=r['sessions']))
    return result

@router.get('/overview')
def overview(hostname:Optional[str]=None,hours:int=Query(24,ge=1,le=168)):
    now=datetime.now(timezone.utc); since=now-timedelta(hours=hours)
    with closing(db()) as c,c,c.cursor(cursor_factory=RealDictCursor) as cur:
        ssh,partial_ssh=read_events(cur,'security_ssh_events',hostname,since,50000)
        sudo,partial_sudo=read_events(cur,'security_sudo_events',hostname,since,20000)
        sessions=read_sessions(cur,hostname,now)
        cur.execute('SELECT * FROM security_collection_status WHERE (%s IS NULL OR hostname=%s) ORDER BY hostname',(hostname,hostname)); status=rows(cur)
        cur.execute('SELECT * FROM security_session_history WHERE (%s IS NULL OR hostname=%s) AND last_observed >= %s ORDER BY last_observed DESC LIMIT 100',(hostname,hostname,since)); history=rows(cur)
    failed=[e for e in ssh if e['kind']=='FAILED_LOGIN']; successful=[e for e in ssh if e['kind']=='SUCCESS_LOGIN']; commands=[e for e in sudo if e['kind']=='SUDO_COMMAND']
    for e in ssh:
        if e['source_ip']: e['source_ip']=str(e['source_ip']).split('/')[0]
    classified=classify(ssh); levels={'Informational':0,'Low':1,'Medium':2,'High':3,'Critical':4}
    alerts=sorted([x for x in classified if levels[x['risk']]>=2],key=lambda x:(levels[x['risk']],x['last_seen']),reverse=True)
    targets=Counter(e['username'] for e in failed if e['username'])
    trend=defaultdict_counter(ssh,now,hours)
    return dict(window_hours=hours,partial=partial_ssh or partial_sudo,summary=dict(failed=len(failed),successful=len(successful),source_ips=len({e['source_ip'] for e in failed if e['source_ip']}),active_sessions=sum(len(x['sessions']) for x in sessions if not x['stale']),stale_session_hosts=sum(x['stale'] for x in sessions),sudo_commands=len(commands),critical_alerts=sum(x['risk']=='Critical' for x in alerts)),top_attackers=classified[:5],alerts=alerts[:100],attack_counts=dict(Counter(x['attack_type'] for x in classified)),targeted_users=[{'username':u,'attempts':n} for u,n in targets.most_common(5)],recent_success=successful[:30],recent_ssh=ssh[:100],recent_sudo=sudo[:100],sessions=sessions,session_history=history,collection=status,trend=trend,rules=RULES)
def defaultdict_counter(ssh,now,hours):
    start=now.replace(minute=0,second=0,microsecond=0)-timedelta(hours=hours)
    out={start+timedelta(hours=i):{'time':start+timedelta(hours=i),'failed':0,'successful':0} for i in range(hours+1)}
    for e in ssh:
        t=e['event_time'].astimezone(timezone.utc).replace(minute=0,second=0,microsecond=0)
        if t in out: out[t]['failed' if e['kind']=='FAILED_LOGIN' else 'successful']+=1
    return list(out.values())

@router.get('/rules')
def rules(): return RULES
