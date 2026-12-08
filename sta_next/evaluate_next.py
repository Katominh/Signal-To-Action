#!/usr/bin/env python3
"""E02: bounded, offline reliability and scalability probes; NO firewall modifications."""
import argparse,csv,importlib,json,os,pathlib,resource,statistics,sys,tempfile,time,traceback
from unittest.mock import patch
from datetime import datetime,timezone

FIELDS=['component','case','size','trial','expected','observed','status','elapsed_ms','events_per_sec','rss_mb','notes']
rows=[]
def log(component,case,n,trial,expected,observed,seconds,notes=''):
    status='PASS' if expected==observed else 'FAIL'
    rows.append(dict(component=component,case=case,size=n,trial=trial,expected=json.dumps(expected,sort_keys=True),observed=json.dumps(observed,sort_keys=True),status=status,elapsed_ms=round(seconds*1000,4),events_per_sec=round(n/seconds,1) if seconds>0 else 0,rss_mb=round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss/1024,2),notes=notes))
def err(component,case,n,trial,ex):
    log(component,case,n,trial,{'exception':None},{'exception':repr(ex)},0,traceback.format_exc()[-600:])
def read_events(helper,path,offset):
    result=helper.read_new_json(str(path),offset)
    if isinstance(result,tuple):return result
    return next(iter(result))
def log_recovery(helper,d):
    p=pathlib.Path(d)/'events.jsonl'
    # Unique IDs and actual delivered records, not just number of lines.
    p.write_text(''.join(json.dumps({'id':i,'pad':'x'*40})+'\n' for i in range(100)),encoding='utf8')
    try:
        events,offset=read_events(helper,p,0)
        log('log_reader','initial_read',100,1,{'ids':list(range(100))},{'ids':[e.get('id') for e in events]},0,'Correctness only; no performance interpretation')
        with p.open('a') as f:f.write(json.dumps({'id':100})+'\n')
        t=time.perf_counter();events,new=read_events(helper,p,offset);dt=time.perf_counter()-t
        log('log_reader','append',1,1,{'ids':[100]},{'ids':[e.get('id') for e in events]},dt)
        # Rotation where replacement is larger than old offset; inode awareness needed.
        old=p.with_suffix('.old');p.rename(old)
        p.write_text(''.join(json.dumps({'id':i,'pad':'y'*80})+'\n' for i in range(200,400)),encoding='utf8')
        t=time.perf_counter();events,new=read_events(helper,p,new);dt=time.perf_counter()-t
        log('log_reader','rotation_new_larger_file',200,1,{'ids':list(range(200,400))},{'ids':[e.get('id') for e in events]},dt,'Rotation recovery expected to consume all replacement-file records; may fail if only offset is tracked')
        p.write_text(json.dumps({'id':500})+'\n',encoding='utf8')
        t=time.perf_counter();events,new=read_events(helper,p,new);dt=time.perf_counter()-t
        log('log_reader','truncation',1,1,{'ids':[500]},{'ids':[e.get('id') for e in events]},dt)
        p.write_text(json.dumps({'id':600})+'\n'+json.dumps({'id':601}),encoding='utf8')
        t=time.perf_counter();events,new=read_events(helper,p,0);dt=time.perf_counter()-t
        log('log_reader','incomplete_last_line',1,1,{'ids':[600]},{'ids':[e.get('id') for e in events]},dt)
    except Exception as ex:err('log_reader','recovery_exception',0,1,ex)
def critical(i,unique=True):
    return {'is_critical':True,'time_utc':f'2026-12-08T00:00:{i%60:02d}Z' if not unique else f'2026-12-08T00:{i//60:02d}:{i%60:02d}Z','src_ip':'10.1.1.10','dst_port':8080,'protocol':'TCP'}
def firewall_tests(fw,d):
    p=pathlib.Path(d)/'synthetic_critical.jsonl'
    # Mock all firewall and persistence side effects; real processing function still executes.
    for n in (100,1000,10000,50000):
        p.write_text(''.join(json.dumps({'is_critical':False,'seq':i})+'\n' for i in range(n)),encoding='utf8')
        for trial in range(1,4):
            try:
                fw.HANDLED.clear()
                with patch.object(fw,'block_ip',return_value=True),patch.object(fw,'save_handled',return_value=None):
                    t=time.perf_counter();ok=fw.process_JSON(str(p));dt=time.perf_counter()-t
                log('firewall','historical_file_rescan',n,trial,{'completed':True},{'completed':bool(ok)},dt,'Full historical JSONL reread; zero critical events; simulated firewall, not enforcement')
            except Exception as ex:err('firewall','historical_file_rescan',n,trial,ex)
    # Distinct alerts at same second and identical tuple should be treated independently for this policy probe.
    p.write_text(''.join(json.dumps(critical(i,unique=False))+'\n' for i in range(20)),encoding='utf8')
    try:
        fw.HANDLED.clear();calls=[]
        with patch.object(fw,'block_ip',side_effect=lambda *args,**kw:calls.append(args) or True),patch.object(fw,'save_handled',return_value=None):
            t=time.perf_counter();fw.process_JSON(str(p));dt=time.perf_counter()-t
        log('firewall','same_second_distinct_alerts',20,1,{'processed':20},{'processed':len(calls)},dt,'Capability probe: event identity collisions; same-IP repeated block actions may intentionally deduplicate—interpret as alert-handling granularity, not automatically a security failure')
    except Exception as ex:err('firewall','same_second_distinct_alerts',20,1,ex)
    # Large historical log with one new critical event at end: measure time to notice it during a scan.
    for n in (1000,10000,50000):
        p.write_text(''.join(json.dumps({'is_critical':False,'seq':i})+'\n' for i in range(n))+json.dumps(critical(n))+'\n',encoding='utf8')
        for trial in range(1,4):
            try:
                fw.HANDLED.clear();calls=[]
                with patch.object(fw,'block_ip',side_effect=lambda *args,**kw:calls.append(args) or True),patch.object(fw,'save_handled',return_value=None):
                    t=time.perf_counter();fw.process_JSON(str(p));dt=time.perf_counter()-t
                log('firewall','new_alert_after_history',n,trial,{'new_alerts_processed':1},{'new_alerts_processed':len(calls)},dt,'Function processing delay only, excludes poll interval and iptables enforcement')
            except Exception as ex:err('firewall','new_alert_after_history',n,trial,ex)
def main():
    ap=argparse.ArgumentParser();ap.add_argument('--repo',default='.');ap.add_argument('--out',default='sta_next/results');a=ap.parse_args()
    repo=pathlib.Path(a.repo).resolve();out=pathlib.Path(a.out).resolve();out.mkdir(parents=True,exist_ok=True)
    sys.path.insert(0,str(repo))
    with tempfile.TemporaryDirectory(prefix='sta_e02_') as d:
        os.chdir(d)
        try:helper=importlib.import_module('json_logging.helper_functions');log_recovery(helper,d)
        except Exception as ex:err('setup','helper_import',0,1,ex)
        try:fw=importlib.import_module('automated_response.automated_blocking');firewall_tests(fw,d)
        except Exception as ex:err('setup','firewall_import',0,1,ex)
    with (out/'raw_results.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows)
    groups={}
    for r in rows:groups.setdefault((r['component'],r['case'],r['size']),[]).append(r)
    summary=[]
    for (component,case,n),rs in sorted(groups.items()):
        times=[r['elapsed_ms'] for r in rs if r['elapsed_ms']>0]
        summary.append({'component':component,'case':case,'size':n,'trials':len(rs),'passed':sum(r['status']=='PASS' for r in rs),'failed':sum(r['status']=='FAIL' for r in rs),'median_ms':statistics.median(times) if times else None,'max_ms':max(times) if times else None})
    (out/'summary.json').write_text(json.dumps({'evaluation':'E02 reliability and firewall scan scaling','timestamp_utc':datetime.now(timezone.utc).isoformat(),'limitations':['Offline synthetic inputs; no actual packet detection or firewall enforcement','Memory measurement is cumulative peak RSS, not per-trial usage','Some expected behaviors are proposed requirements, not documented product specifications','No sustained load or full pipeline throughput measured'],'summary':summary},indent=2))
    print('Results:',out/'raw_results.csv',out/'summary.json');print('PASS:',sum(r['status']=='PASS' for r in rows),'FAIL:',sum(r['status']=='FAIL' for r in rows))
if __name__=='__main__':main()
