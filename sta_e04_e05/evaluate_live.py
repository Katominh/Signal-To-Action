#!/usr/bin/env python3
"""Bounded localhost honeypot -> correlation -> triage evaluation; no firewall changes."""
import argparse,csv,json,os,socket,time,statistics,datetime,urllib.error
from pathlib import Path

FILES=['honeypot_events.jsonl','correlated_events.jsonl','triaged_events.jsonl','critical_events.jsonl']

def read_new(path,offset):
    try:
        with path.open('rb') as f:
            f.seek(offset); raw=f.read(); end=f.tell()
    except FileNotFoundError:return [],offset
    records=[]
    for line in raw.splitlines():
        try: records.append(json.loads(line))
        except (ValueError,UnicodeDecodeError):pass
    return records,end

def proc_metrics():
    found={}
    for p in Path('/proc').iterdir():
        if not p.name.isdigit():continue
        try:
            cmd=(p/'cmdline').read_bytes().replace(b'\0',b' ').decode(errors='replace')
            if 'python' not in cmd:continue
            key=next((k for k in ['json_logging.scan_logs','triage_alert.triage','automated_blocking.py','triage_alert.honeypot'] if k in cmd),None)
            if not key:continue
            status=(p/'status').read_text()
            rss=next((int(l.split()[1]) for l in status.splitlines() if l.startswith('VmRSS:')),0)
            stat=(p/'stat').read_text().split()
            found[key]={'pid':int(p.name),'rss_kib':rss,'cpu_ticks':int(stat[13])+int(stat[14])}
        except (OSError,ValueError,IndexError):pass
    return found

def request(host,port,timeout):
    start=time.perf_counter()
    s=socket.socket();s.settimeout(timeout)
    srcport=None; status='error';err=''
    try:
        s.connect((host,port));srcport=s.getsockname()[1]
        s.sendall(f'GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n'.encode())
        chunk=s.recv(1024)
        status=chunk.split(b'\r\n',1)[0].decode(errors='replace')
    except Exception as e:err=str(e)
    finally:s.close()
    return {'src_port':srcport,'http_status':status,'error':err,'request_ms':round((time.perf_counter()-start)*1000,3),'sent_epoch':time.time()}

def pct(values,p):
    if not values:return None
    v=sorted(values);i=(len(v)-1)*p/100;lo=int(i);hi=min(lo+1,len(v)-1)
    return round(v[lo]+(v[hi]-v[lo])*(i-lo),3)

def main():
    ap=argparse.ArgumentParser();ap.add_argument('--repo',default='.');ap.add_argument('--out',default='sta_e04_e05/results');ap.add_argument('--host',default='127.0.0.1');ap.add_argument('--port',type=int,default=8080);ap.add_argument('--timeout',type=float,default=12);args=ap.parse_args()
    if args.host!='127.0.0.1':ap.error('Safety: only localhost is permitted')
    repo=Path(args.repo).resolve();out=Path(args.out).resolve();out.mkdir(parents=True,exist_ok=True)
    offsets={name:(repo/name).stat().st_size if (repo/name).exists() else 0 for name in FILES}
    processes_before=proc_metrics(); trials=[]; events={name:[] for name in FILES}
    # Bounded total: 5+20+50=75, local only, sequential and modest rates.
    for batch_size,delay in [(5,0.2),(20,0.1),(50,0.05)]:
        started=time.perf_counter(); rows=[]
        for _ in range(batch_size):
            rows.append(request(args.host,args.port,2));time.sleep(delay)
        elapsed=time.perf_counter()-started
        trials.append({'batch_size':batch_size,'duration_s':round(elapsed,3),'requests_per_sec':round(batch_size/elapsed,2),'http_successes':sum(' 200 ' in r['http_status'] for r in rows),'http_errors':sum(bool(r['error']) for r in rows),'request_p50_ms':pct([r['request_ms'] for r in rows],50),'request_p95_ms':pct([r['request_ms'] for r in rows],95),'request_p99_ms':pct([r['request_ms'] for r in rows],99)})
        for r in rows:r['batch_size']=batch_size
        events.setdefault('requests',[]).extend(rows)
        # Allow 2 seconds for downstream pollers to catch up.
        time.sleep(2)
        for name in FILES:
            new,offsets[name]=read_new(repo/name,offsets[name]);events[name].extend(new)
    deadline=time.monotonic()+args.timeout
    while time.monotonic()<deadline:
        for name in FILES:
            new,offsets[name]=read_new(repo/name,offsets[name]);events[name].extend(new)
        time.sleep(.25)
    processes_after=proc_metrics()
    ports={r['src_port'] for r in events['requests'] if r['src_port'] is not None}
    def relevant(name):
        return [e for e in events[name] if isinstance(e,dict) and e.get('src_ip')=='127.0.0.1' and e.get('src_port') in ports and (name=='honeypot_events.jsonl' or e.get('source')=='honeypot')]
    counts={name:{'all_new':len(events[name]),'matched_by_port':len(relevant(name))} for name in FILES}
    # src_port is only a heuristic: some modules may drop src_port, and port reuse is possible.
    result={'type':'bounded live localhost observation','scope':'honeypot HTTP availability, pipeline file propagation and request latency; not end-to-end response latency or max throughput','timestamp_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'repo':str(repo),'batches':trials,'record_counts':counts,'processes_before':processes_before,'processes_after':processes_after,'caveats':['Counts include concurrent background events; port matching is heuristic.','Honeypot may have preexisting hit counts; no clean reset performed.','No packet enforcement test and no firewall changes.','HTTP request latency is not detection-to-block latency.','Only 75 bounded localhost requests; not saturation or maximum throughput.']}
    (out/'summary.json').write_text(json.dumps(result,indent=2))
    with (out/'requests.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=['batch_size','src_port','http_status','error','request_ms','sent_epoch']);w.writeheader();w.writerows(events['requests'])
    with (out/'observed_events.json').open('w') as f:json.dump({name:events[name] for name in FILES},f,indent=2)
    print('Saved:',out/'summary.json',out/'requests.csv',out/'observed_events.json',sep='\n')
    print('Requests:',len(events['requests']),'HTTP successes:',sum(x['http_successes'] for x in trials))
    print('New records:',{k:v['all_new'] for k,v in counts.items()})
if __name__=='__main__':main()
