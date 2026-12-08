#!/usr/bin/env python3
"""B03: isolated loopback functional/performance test of the actual honeypot handler."""
import argparse, ast, csv, json, os, statistics, subprocess, sys, tempfile, textwrap
from pathlib import Path

CHILD = r'''
import importlib.util, json, os, sys, threading, time, urllib.request, http.server, statistics
from pathlib import Path
source = Path(sys.argv[1]); requests_n = int(sys.argv[2]); trial = int(sys.argv[3]); output = Path(sys.argv[4])
spec = importlib.util.spec_from_file_location('sta_honeypot_b03', source)
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
handler = getattr(module, 'HoneypotHandler', None)
if handler is None:
    raise RuntimeError('HoneypotHandler class missing')
# Bind only loopback with an ephemeral port. Never launch the module's main routine.
server = http.server.HTTPServer(('127.0.0.1', 0), handler)
thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
url = 'http://127.0.0.1:%d/' % server.server_port
latencies = []; statuses = []; errors = []
try:
    for i in range(requests_n):
        begin = time.perf_counter_ns()
        try:
            with urllib.request.urlopen(url, timeout=3) as response:
                statuses.append(response.status)
                response.read(4096)
        except Exception as e:
            errors.append(str(e)); statuses.append(None)
        latencies.append((time.perf_counter_ns()-begin)/1e6)
finally:
    server.shutdown(); server.server_close(); thread.join(timeout=3)

def lines(filename):
    p = Path(filename)
    if not p.exists(): return []
    result=[]
    for line in p.read_text(encoding='utf-8').splitlines():
        try: result.append(json.loads(line))
        except json.JSONDecodeError: result.append({'_malformed':line})
    return result
# The code shared earlier uses these relative paths.
records = lines('honeypot_events.jsonl')
alerts = lines('correlated_events.jsonl')
expected_alerts = max(0, requests_n - 4)
# For count >=5 the code writes an alert for every further request.
result = dict(trial=trial, requests=requests_n, successful_responses=sum(s == 200 for s in statuses),
    recorded_requests=len(records), critical_alerts=len(alerts), expected_critical_alerts=expected_alerts,
    threshold_correct=(len(alerts)==expected_alerts), requests_logged=(len(records)==requests_n),
    mean_response_ms=round(statistics.mean(latencies),4) if latencies else 0,
    median_response_ms=round(statistics.median(latencies),4) if latencies else 0,
    max_response_ms=round(max(latencies),4) if latencies else 0,
    errors='; '.join(errors[:3]),
    critical_records_valid=all(x.get('source')=='honeypot' and x.get('event_type')=='honeypot' for x in alerts))
output.write_text(json.dumps(result))
'''

def safety_check(source):
    """Reject obvious non-isolated file/network patterns rather than touching production."""
    text = source.read_text(encoding='utf-8')
    tree = ast.parse(text)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            value = node.value
            if value.startswith(('/var/log/', '/var/lib/', '/etc/', '/home/')):
                raise RuntimeError('Source contains an absolute system path; refusing automated test: '+value)
    if 'HoneypotHandler' not in text:
        raise RuntimeError('Expected HoneypotHandler not found; no test was run')

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project-root', type=Path, default=Path('.'))
    p.add_argument('--output', type=Path, default=Path('signal_to_action_b03/results'))
    p.add_argument('--runs', type=int, default=5)
    p.add_argument('--counts', nargs='+', type=int, default=[1,4,5,8,12])
    args=p.parse_args()
    if args.runs<1 or not args.counts or any(n<1 or n>100 for n in args.counts):
        p.error('runs must be positive and counts must be between 1 and 100')
    source=(args.project_root/'triage_alert'/'honeypot.py').resolve()
    if not source.is_file(): p.error('Missing '+str(source))
    safety_check(source)
    args.output.mkdir(parents=True, exist_ok=True)
    rows=[]
    for count in args.counts:
        for trial in range(1,args.runs+1):
            with tempfile.TemporaryDirectory(prefix='sta_b03_') as tmp:
                result_path=Path(tmp)/'result.json'
                proc=subprocess.run([sys.executable,'-c',CHILD,str(source),str(count),str(trial),str(result_path)],
                                    cwd=tmp,capture_output=True,text=True,timeout=max(20,count*4))
                if proc.returncode==0 and result_path.exists():
                    row=json.loads(result_path.read_text())
                    row['error_detail']=''
                else:
                    row=dict(trial=trial,requests=count,successful_responses=0,recorded_requests=0,
                        critical_alerts=0,expected_critical_alerts=max(0,count-4),
                        threshold_correct=False,requests_logged=False,mean_response_ms=0,
                        median_response_ms=0,max_response_ms=0,errors='',critical_records_valid=False,
                        error_detail=(proc.stderr or proc.stdout)[-1200:])
                row['pass']=bool(row['successful_responses']==count and row['threshold_correct']
                    and row['requests_logged'] and row['critical_records_valid'] and not row['errors']
                    and not row['error_detail'])
                rows.append(row)
                print(f"count={count:2} trial={trial} {'PASS' if row['pass'] else 'FAIL'} "
                      f"alerts={row['critical_alerts']}/{row['expected_critical_alerts']}",flush=True)
    fields=list(rows[0])
    with (args.output/'raw_results.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(rows)
    with (args.output/'summary.csv').open('w',newline='',encoding='utf-8') as f:
        fields2=['requests_per_trial','trials','passed','mean_response_ms','mean_critical_alerts','expected_alerts']
        w=csv.DictWriter(f,fieldnames=fields2);w.writeheader()
        for n in args.counts:
            group=[r for r in rows if r['requests']==n]
            w.writerow(dict(requests_per_trial=n,trials=len(group),passed=sum(r['pass'] for r in group),
                mean_response_ms=round(statistics.mean(r['mean_response_ms'] for r in group),4),
                mean_critical_alerts=round(statistics.mean(r['critical_alerts'] for r in group),2),
                expected_alerts=max(0,n-4)))
    metadata=dict(benchmark='B03 honeypot loopback functional benchmark',source_file=str(source),
        trials=args.runs,request_counts=args.counts,environment='isolated subprocess, localhost only, temporary working directory',
        limitations=['Measures HTTP response time, not detection-to-firewall latency',
        'Tests one source IP per trial; process restarts reset counters',
        'Assumes relative output files honeypot_events.jsonl and correlated_events.jsonl',
        'Does not test live Kali traffic or production firewall',
        'Any source changes to paths/handler may require adapter changes'])
    (args.output/'metadata.json').write_text(json.dumps(metadata,indent=2),encoding='utf-8')
    print('\nSaved:',args.output)
    return 0 if all(r['pass'] for r in rows) else 1
if __name__=='__main__': sys.exit(main())
