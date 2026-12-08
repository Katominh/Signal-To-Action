#!/usr/bin/env python3
"""B04: isolated firewall-control tests against actual automated_blocking.py.
No real iptables commands are executed. Python stdlib only.
"""
import argparse
import csv
import importlib.util
import json
import statistics
import subprocess
import sys
import tempfile
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

SCENARIOS = ('valid_block', 'duplicate_block', 'unblock', 'allowlisted_ip', 'invalid_ip', 'invalid_port', 'invalid_protocol')
FIELDS = ('scenario','trial','passed','duration_ms','peak_memory_kib','commands','rules_after','blocklist_lines','error')

class FakeFirewall:
    def __init__(self):
        self.rules = set()
        self.calls = []
    def run(self, args, *a, **kw):
        if isinstance(args, str):
            raise AssertionError('Shell commands are not permitted in this benchmark')
        args = list(map(str, args))
        self.calls.append(args)
        if not args or Path(args[0]).name not in ('iptables', 'sudo'):
            raise AssertionError('Unexpected external command: ' + repr(args))
        if Path(args[0]).name == 'sudo':
            args = args[1:]
        if not args or Path(args[0]).name != 'iptables':
            raise AssertionError('Unexpected command: ' + repr(args))
        if len(args) < 3 or args[1] not in ('-C','-I','-D') or args[2] != 'INPUT':
            raise AssertionError('Unexpected iptables operation: ' + repr(args))
        action = args[1]
        key = tuple(args[3:])
        if action == '-C':
            rc = 0 if key in self.rules else 1
        elif action == '-I':
            self.rules.add(key)
            rc = 0
        else:
            rc = 0 if key in self.rules else 1
            self.rules.discard(key)
        result = subprocess.CompletedProcess(args, rc, stdout='', stderr='')
        if kw.get('check') and rc:
            raise subprocess.CalledProcessError(rc, args)
        return result

def load_module(root):
    path = root.resolve() / 'automated_response' / 'automated_blocking.py'
    if not path.is_file():
        raise FileNotFoundError(f'Cannot find {path}')
    spec = importlib.util.spec_from_file_location('_sta_b04_firewall', path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)  # __main__ loop must not run on import
    for name in ('block_ip','remove_block'):
        if not callable(getattr(module,name,None)):
            raise RuntimeError(f'Missing {name}() in {path}')
    return module, path

def count_lines(path):
    if not path.exists():
        return 0
    return sum(bool(line.strip()) for line in path.read_text().splitlines())

def execute(mod, scenario, trial):
    with tempfile.TemporaryDirectory(prefix='sta_b04_') as td:
        fake = FakeFirewall()
        directory = Path(td)
        blocklist = directory / 'blocklist.txt'
        handled = directory / 'handled_events.txt'
        # Patch both module variables and subprocess.run for the entire test.
        with patch.object(mod, 'DIR', directory, create=True), \
             patch.object(mod, 'BLOCKLIST', blocklist, create=True), \
             patch.object(mod, 'HANDLED_FILE', handled, create=True), \
             patch.object(mod.subprocess, 'run', side_effect=fake.run):
            if hasattr(mod, 'HANDLED'):
                mod.HANDLED.clear()
            ip = '198.51.100.25'  # RFC 5737 documentation address, never contacted
            port, proto = 8080, 'tcp'
            tracemalloc.start()
            start = time.perf_counter_ns()
            error = ''
            try:
                if scenario == 'valid_block':
                    mod.block_ip(ip,port,proto)
                    passed = len(fake.rules)==1 and count_lines(blocklist)==1
                elif scenario == 'duplicate_block':
                    mod.block_ip(ip,port,proto)
                    mod.block_ip(ip,port,proto)
                    passed = len(fake.rules)==1 and count_lines(blocklist)==1
                elif scenario == 'unblock':
                    mod.block_ip(ip,port,proto)
                    mod.remove_block(ip,port,proto)
                    passed = not fake.rules and count_lines(blocklist)==0
                elif scenario == 'allowlisted_ip':
                    with patch.object(mod,'ALLOWLIST',['198.51.100.25'],create=True):
                        mod.block_ip(ip,port,proto)
                    passed = not fake.rules and count_lines(blocklist)==0
                elif scenario == 'invalid_ip':
                    mod.block_ip('not-an-ip',port,proto)
                    passed = not fake.rules and count_lines(blocklist)==0
                elif scenario == 'invalid_port':
                    mod.block_ip(ip,0,proto)
                    passed = not fake.rules and count_lines(blocklist)==0
                elif scenario == 'invalid_protocol':
                    mod.block_ip(ip,port,'icmp')
                    passed = not fake.rules and count_lines(blocklist)==0
                else:
                    raise ValueError(scenario)
            except Exception as exc:
                passed = False
                error = f'{type(exc).__name__}: {exc}'
            elapsed = (time.perf_counter_ns()-start)/1e6
            _,peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            return dict(scenario=scenario,trial=trial,passed=passed,
                        duration_ms=round(elapsed,4),peak_memory_kib=round(peak/1024,2),
                        commands=len(fake.calls),rules_after=len(fake.rules),
                        blocklist_lines=count_lines(blocklist),error=error)

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--project-root',type=Path,default=Path('.'))
    p.add_argument('--output',type=Path,default=Path('signal_to_action_b04/results'))
    p.add_argument('--runs',type=int,default=5)
    a=p.parse_args()
    if a.runs<1: p.error('--runs must be positive')
    mod,path=load_module(a.project_root)
    a.output.mkdir(parents=True,exist_ok=True)
    rows=[]
    for scenario in SCENARIOS:
        for trial in range(1,a.runs+1):
            result=execute(mod,scenario,trial)
            rows.append(result)
            print(f"{scenario:18} trial {trial:2}: {'PASS' if result['passed'] else 'FAIL'} {result['error']}",flush=True)
    with (a.output/'raw_results.csv').open('w',newline='',encoding='utf-8') as f:
        w=csv.DictWriter(f,fieldnames=FIELDS);w.writeheader();w.writerows(rows)
    with (a.output/'summary.csv').open('w',newline='',encoding='utf-8') as f:
        fields=('scenario','trials','passed','mean_ms','median_ms','stdev_ms','mean_peak_memory_kib')
        w=csv.DictWriter(f,fieldnames=fields);w.writeheader()
        for scenario in SCENARIOS:
            subset=[r for r in rows if r['scenario']==scenario]
            durations=[r['duration_ms'] for r in subset]
            w.writerow(dict(scenario=scenario,trials=len(subset),passed=sum(r['passed'] for r in subset),
                mean_ms=round(statistics.mean(durations),4),median_ms=round(statistics.median(durations),4),
                stdev_ms=round(statistics.stdev(durations),4) if len(durations)>1 else 0,
                mean_peak_memory_kib=round(statistics.mean(r['peak_memory_kib'] for r in subset),2)))
    meta=dict(benchmark='B04 simulated firewall-control',source_file=str(path),
        created_utc=datetime.now(timezone.utc).isoformat(),runs_per_scenario=a.runs,
        scenarios=SCENARIOS,limitations=[
        'Real automated_blocking.py functions tested with mocked iptables subprocess calls',
        'No actual firewall commands executed; does not prove live packet blocking',
        'No end-to-end detection-to-enforcement latency measured',
        'Only block_ip/remove_block and validation covered; expiration, request queues and polling not covered',
        'Function return values are not used; filesystem and simulated rules are checked',
        'tracemalloc is Python-tracked allocation, not total RSS'])
    (a.output/'metadata.json').write_text(json.dumps(meta,indent=2),encoding='utf-8')
    print(f"\nResults: {a.output}; passed {sum(r['passed'] for r in rows)}/{len(rows)}")
    return 0 if all(r['passed'] for r in rows) else 1

if __name__=='__main__':
    sys.exit(main())
