#!/usr/bin/env python3
"""Signal-To-Action: bounded, failure-preserving offline capability evaluation.
Run from repository root: python3 /path/to/evaluate.py
Never modifies firewall or production log files; executes in temporary working directory.
"""
import argparse, csv, importlib, json, os, pathlib, random, resource, statistics, sys, tempfile, time, traceback
from collections import Counter
from unittest.mock import patch

FIELDS=['component','case','trial','events','expected','observed','correct','elapsed_ms','throughput_eps','rss_mb','status','details']
rows=[]

def record(component,case,trial,n,expected,observed,elapsed,details=''):
    ok=(expected==observed)
    rows.append(dict(component=component,case=case,trial=trial,events=n,expected=json.dumps(expected,sort_keys=True),observed=json.dumps(observed,sort_keys=True),correct=int(ok),elapsed_ms=round(elapsed*1000,3),throughput_eps=round(n/elapsed,2) if elapsed>0 else None,rss_mb=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,2),status='PASS' if ok else 'FAIL',details=str(details)[:1500]))

def event(ip='10.10.1.10',severity=3,port=443,source='suricata',kind='alert'):
    return {'source':source,'event_type':kind,'src_ip':ip,'dst_ip':'10.10.2.20','src_port':50123,'dst_port':port,'protocol':'TCP','severity':severity,'time_utc':'2026-12-07T12:00:00+00:00'}

def triage_cases(triage):
    """Independent policy expectations; tests expose rule limitations, NOT real-world threat detection accuracy."""
    scenarios=[
        ('benign_https_first',[(event(ip='10.10.0.1',severity=3,port=443), 'low')]),
        ('high_severity_alert',[(event(ip='10.10.0.2',severity=1,port=443),'high')]),
        ('failed_ssh_first',[(event(ip='10.10.0.3',severity=2,port=22),'high')]),
        ('honeypot_critical',[(event(ip='10.10.0.4',source='honeypot',kind='honeypot',port=8080),'critical')]),
        # Independent desired behavior: repeated low-severity HTTPS should not become high risk solely by volume.
        ('benign_https_repeated',[(event(ip='10.10.0.5',severity=3,port=443),'low') for _ in range(15)]),
        # Detection limitation probe: one severe alert should arguably merit critical response.
        ('severe_alert_critical_expectation',[(event(ip='10.10.0.6',severity=1,port=443),'critical')]),
    ]
    for name,inputs in scenarios:
        try:
            if hasattr(triage,'ip_event_count'): triage.ip_event_count.clear()
            got=[]; start=time.perf_counter()
            for e,desired in inputs:
                output=triage.triageEvent(dict(e))
                got.append(output.get('priority',output.get('risk_level',output.get('classification','UNKNOWN'))))
            elapsed=time.perf_counter()-start
            expected=[x[1] for x in inputs]
            record('triage',name,1,len(inputs),expected,got,elapsed,'Independent behavioral expectation; inspect disagreements. Synthetic cases do not establish operational precision/recall.')
        except Exception as exc: record('triage',name,1,len(inputs),[x[1] for x in inputs],{'exception':repr(exc)},0,traceback.format_exc())

def make_pair(i,delta=0,reverse=False):
    # Normalized records expected by core_functions; keys intentionally explicit.
    from datetime import datetime,timedelta,timezone
    stamp=datetime(2026,12,7,12,0,0,tzinfo=timezone.utc)+timedelta(seconds=i*20)
    src=f'10.{(i//60000)%200+1}.{(i//250)%240+1}.{i%240+1}'
    dst='172.16.2.5'; sport=10000+(i%50000); dport=443
    z={'time_utc':stamp.isoformat(),'src_ip':src,'dst_ip':dst,'src_port':sport,'dst_port':dport,'protocol':'TCP','duration':1.0,'source':'zeek'}
    a={'time_utc':(stamp+timedelta(seconds=delta)).isoformat(),'src_ip':src,'dst_ip':dst,'src_port':sport,'dst_port':dport,'protocol':'TCP','severity':2,'source':'suricata'}
    if reverse: a['src_ip'],a['dst_ip']=a['dst_ip'],a['src_ip']; a['src_port'],a['dst_port']=a['dst_port'],a['src_port']
    return a,z

def correlation_cases(core,helper):
    # Keep state files in temp dir. Prevent persistence via both imported and defining references.
    for n in (100,1000,5000):
        for trial in range(1,4):
            cases=[('matched',0,0,False),('outside_window',12,0,False),('reverse_direction',0,0,True),('missing_zeek',0,1,False)]
            for name,delta,missing,reverse in cases:
                alerts=[]; zeeks=[]
                for i in range(n):
                    a,z=make_pair(i,delta,reverse); alerts.append(a)
                    if not missing: zeeks.append(z)
                try:
                    start=time.perf_counter()
                    with patch.object(core,'store_pending',lambda *a,**k:None,create=True):
                        result=core.correlate_events(alerts,zeeks)
                    elapsed=time.perf_counter()-start
                    if isinstance(result,tuple): matched=result[0]
                    else: matched=result
                    if isinstance(matched,list):
                        # Matching output may include unmatched events; count explicitly matched source pairs.
                        paired=sum(1 for e in matched if isinstance(e,dict) and (('suricata' in str(e.get('sources','')).lower() and 'zeek' in str(e.get('sources','')).lower()) or (e.get('suricata') is not None and e.get('zeek') is not None)))
                        observed={'paired':paired,'returned':len(matched)}
                        # Expected matched count only; preserve output count as diagnostic.
                        expected={'paired':0 if missing or delta>6 else n,'returned':len(matched)}
                    else:
                        observed={'output_type':type(matched).__name__}; expected={'paired':0 if missing or delta>6 else n}
                    record('correlation',name,trial,n,expected,observed,elapsed,'Pair extraction depends on output schema; verify actual record fields before interpreting failures.')
                except Exception as exc: record('correlation',name,trial,n,{'paired':0 if missing or delta>6 else n},{'exception':repr(exc)},0,traceback.format_exc())

def performance(triage):
    # Each trial fresh count state; same workload across sizes; actual function processing only.
    for n in (100,1000,10000,50000):
        for trial in range(1,6):
            try:
                if hasattr(triage,'ip_event_count'):triage.ip_event_count.clear()
                inputs=[event(ip=f'10.20.{(i//250)%250}.{i%250+1}',severity=(i%3)+1,port=(22 if i%4==0 else 443)) for i in range(n)]
                start=time.perf_counter(); out=[triage.triageEvent(e) for e in inputs]; elapsed=time.perf_counter()-start
                observed={'processed':len(out),'exceptions':0}
                record('performance','triage_scaling',trial,n,{'processed':n,'exceptions':0},observed,elapsed,'CPU-bound function throughput only, not end-to-end pipeline throughput; max RSS cumulative process peak.')
            except Exception as exc:record('performance','triage_scaling',trial,n,{'processed':n,'exceptions':0},{'exception':repr(exc)},0,traceback.format_exc())

def main():
    p=argparse.ArgumentParser();p.add_argument('--repo',default='.');p.add_argument('--out',default='evaluation_results');a=p.parse_args()
    repo=pathlib.Path(a.repo).resolve();out=pathlib.Path(a.out).resolve();out.mkdir(parents=True,exist_ok=True)
    sys.path.insert(0,str(repo))
    with tempfile.TemporaryDirectory(prefix='sta_eval_') as d:
        os.chdir(d)
        modules={}
        for key,path in [('triage','triage_alert.triage'),('core','json_logging.core_functions'),('helper','json_logging.helper_functions')]:
            try:modules[key]=importlib.import_module(path)
            except Exception as exc:
                record('setup',key,0,0,'import successful',repr(exc),0,traceback.format_exc())
        if 'triage' in modules:
            triage_cases(modules['triage']);performance(modules['triage'])
        if 'core' in modules and 'helper' in modules:correlation_cases(modules['core'],modules['helper'])
    with (out/'raw_results.csv').open('w',newline='') as f:
        writer=csv.DictWriter(f,fieldnames=FIELDS);writer.writeheader();writer.writerows(rows)
    groups={}
    for r in rows:groups.setdefault((r['component'],r['case']),[]).append(r)
    summary=[]
    for (component,case),items in sorted(groups.items()):
        durations=[r['elapsed_ms'] for r in items if r['elapsed_ms']>0]
        speeds=[r['throughput_eps'] for r in items if r['throughput_eps'] is not None]
        summary.append({'component':component,'case':case,'trials':len(items),'passed':sum(r['correct'] for r in items),'failed':sum(not r['correct'] for r in items),'median_ms':round(statistics.median(durations),3) if durations else None,'p95_ms':round(sorted(durations)[min(len(durations)-1,int(.95*len(durations)))],3) if durations else None,'median_events_per_sec':round(statistics.median(speeds),2) if speeds else None})
    (out/'summary.json').write_text(json.dumps({'repository':str(repo),'timestamp_utc':__import__('datetime').datetime.now(__import__('datetime').timezone.utc).isoformat(),'warning':'Synthetic offline evaluation. No live detection-rate or firewall enforcement claims. Correlation pairing depends on schema; inspect raw results.','summary':summary},indent=2))
    print('Saved:',out/'raw_results.csv',out/'summary.json');print('PASS',sum(r['correct'] for r in rows),'FAIL',sum(not r['correct'] for r in rows));print('Failures are retained, not suppressed.')
if __name__=='__main__':main()
