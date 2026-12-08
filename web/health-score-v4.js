/* InfraMonitor v4 custom scoring; no unmeasured inputs assumed healthy. */
(function(root){'use strict';
 const valid=n=>typeof n==='number'&&Number.isFinite(n)&&n>=0&&n<=100;
 const count=n=>Number.isSafeInteger(n)&&n>=0;
 const fresh=(t,now,max)=>{const a=now-Date.parse(t);return Number.isFinite(a)&&a>=-60000&&a<=max;};
 const ramp=(n,start)=>Math.max(0,Math.min(1,(n-start)/(100-start)));
 const result=(score,detail,warnings=[])=>({score:score===null?null:Math.max(0,Math.min(100,Math.round(score))),detail,warnings});
 function infra(s,now){
  if(!s||!fresh(s.collected_at,now,180000))return result(null,'Host snapshot missing or older than 3 minutes.');
  const m=s.metrics||{},d=m.disks,svc=m.services,w=[];
  if(Array.isArray(d))for(const x of d)if(valid(x.used_percent)&&x.used_percent>=95)w.push('Critical storage: '+x.path+' '+x.used_percent+'% used.');
  if(Array.isArray(svc))for(const x of svc)if(x.state!=='active')w.push('Required service '+x.name+': '+x.state+'.');
  if(!valid(m.cpu)||!valid(m.memory)||!Array.isArray(d)||!d.length||!d.every(x=>valid(x.used_percent))||!Array.isArray(svc)||!svc.length||!svc.every(x=>typeof x.state==='string'&&x.state))return result(null,'Host metrics incomplete: '+Object.keys(s.errors||{}).join(', '),w);
  const disk=Math.max(...d.map(x=>x.used_percent)),down=svc.filter(x=>x.state!=='active').length;
  const penalties=[25*ramp(m.cpu,70),25*ramp(m.memory,75),25*ramp(disk,75),25*down/svc.length];
  return result(100-penalties.reduce((a,b)=>a+b,0),`CPU ${m.cpu}% | RAM ${m.memory}% | Highest disk ${disk}% | Required services ${svc.length-down}/${svc.length} active`,w);
 }
 function security(d,host,now){
  const a=Array.isArray(d?.alerts)?d.alerts:[],w=[];
  const critical=a.filter(x=>x.risk==='Critical').length,high=a.filter(x=>x.risk==='High').length,medium=a.filter(x=>x.risk==='Medium').length;
  if(critical||Number(d?.summary?.critical_alerts)>0)w.push('Critical security alert(s) detected in the last 24 hours. Investigate immediately.');
  const r=d?.collection?.find(x=>x.hostname===host);
  if(!r||!fresh(r.last_success,now,180000)||r.journal_status!=='ok'||r.session_status!=='ok'||d?.summary?.stale_session_hosts>0||d?.partial||a.length>=100||!Array.isArray(d?.alerts)||!count(d?.summary?.failed)||!count(d?.summary?.critical_alerts)||critical!==d.summary.critical_alerts||critical+high+medium!==a.length)return result(null,'Security coverage incomplete, stale or limited; inspect collector status.',w);
  const fail=d.summary.failed;const p=Math.min(75,60*critical)+Math.min(50,25*high)+Math.min(30,10*medium)+(a.length?0:10*fail/(fail+20));
  return result(100-p,`Last 24h: ${critical} critical | ${high} high | ${medium} medium alert(s) | ${fail} failed SSH`,w);
 }
 function vuln(s,now){const v=s?.vulnerability,c=v?.counts;
  if(!s||!fresh(s.collected_at,now,180000)||v?.status!=='ok'||!fresh(v.scanned_at,now,86400000)||!count(c?.critical)||!count(c?.high)||!count(c?.unknown)||c.unknown>0)return result(null,'Recent valid host OS scan with known severities required. '+(v?.reason||''));
  return Object.assign(result(100-65*c.critical/(c.critical+3)-35*c.high/(c.high+10),`${c.critical} Critical | ${c.high} High unique vulnerability IDs | scan ${new Date(v.scanned_at).toLocaleString()}`,c.critical?['Critical vulnerability findings require remediation.']:[]),{counts:c});
 }
 function overall(i,s,v){const c=v.counts; if([i,s,v].some(x=>x.score===null)||!c)return result(null,'Incomplete coverage');const cap=c.critical>=10?30:c.critical>=5?40:c.critical>=1?59:c.high>=20?69:c.high>=1?79:100;const raw=i.score*.25+s.score*.25+v.score*.5;return result(Math.min(raw,cap),`25% Infrastructure / 25% Security events / 50% Vulnerabilities | Weighted ${Math.round(raw)} | CVE cap ${cap}`);}
 function alertSummary(data,now){const a=data?.alerts||[],c=a.filter(x=>x.risk==='Critical').length,h=a.filter(x=>x.risk==='High').length,m=a.filter(x=>x.risk==='Medium').length;const reports=data?.collection||[];const complete=reports.length>0&&reports.every(x=>fresh(x.last_success,now,180000)&&x.journal_status==='ok'&&x.session_status==='ok')&&!data?.summary?.stale_session_hosts&&!data?.partial&&a.length<100;return {c,h,m,complete};}
 root.IMHealthV4={infra,security,vuln,overall,alertSummary,fresh};
})(typeof globalThis==='object'?globalThis:this);
