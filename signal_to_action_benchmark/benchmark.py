#!/usr/bin/env python3
"""Isolated benchmark of the project's actual correlation and triage functions.
No network traffic, firewall changes, or application log modifications.
"""
import argparse
import csv
import importlib
import types
import json
import random
import statistics
import sys
import time
import tracemalloc
from datetime import datetime, timedelta, timezone
from pathlib import Path

FIELDS = ['timestamp_utc','scenario','batch_size','trial','duration_ms','events_per_sec','expected_matches','actual_matches','correct','peak_memory_kib','notes']


def locate(root):
    """Load json_logging/core_functions.py without modifying the repository."""
    core_path = root.resolve() / "json_logging" / "core_functions.py"
    if not core_path.is_file():
        raise FileNotFoundError(
            f"Cannot find {core_path}. Run from the Signal-To-Action root "
            "or provide --project-root /path/to/Signal-To-Action"
        )

    # The in-memory package allows relative imports such as
    # 'from .helper_functions import ...' without adding __init__.py.
    package_name = "_sta_benchmark_json_logging"
    package = types.ModuleType(package_name)
    package.__path__ = [str(core_path.parent)]
    package.__package__ = package_name
    sys.modules[package_name] = package
    core = importlib.import_module(f"{package_name}.core_functions")
    return core, core_path.parent


def synthesize(n, scenario, seed):
    rng = random.Random(seed)
    now = datetime.now(timezone.utc) - timedelta(seconds=20)
    suricata, zeek = [], []
    for i in range(n):
        src = f'10.{(i // 60000) % 200 + 1}.{(i // 250) % 240 + 1}.{i % 240 + 1}'
        dst = '192.0.2.10'
        port = 10000 + i % 40000
        stamp = now + timedelta(milliseconds=i % 1000)
        # Nonmatching scenario deliberately uses a different destination IP.
        zeek_dst = '192.0.2.11' if scenario == 'unmatched' else dst
        alert = dict(time_utc=stamp.isoformat(), source='suricata', src_ip=src, src_port=port,
                     dst_ip=dst, dst_port=8080, protocol='tcp', suricata_signature='Synthetic test', suricata_severity=3)
        conn = dict(time_utc=(stamp - timedelta(milliseconds=100)).isoformat(), source='zeek',
                    src_ip=src, src_port=port, dst_ip=zeek_dst, dst_port=8080, protocol='tcp',
                    zeek_duration_s=1.0, zeek_orig_bytes=100, zeek_resp_bytes=100, zeek_service='http')
        if scenario == 'reverse':
            conn['src_ip'], conn['dst_ip'] = conn['dst_ip'], conn['src_ip']
            conn['src_port'], conn['dst_port'] = conn['dst_port'], conn['src_port']
        suricata.append(alert)
        zeek.append(conn)
    return suricata, zeek


def run(root, out, runs, sizes, seed):
    core, _ = locate(root)
    # Disable persistence BEFORE invoking correlation: do not touch pending files.
    core.store_pending = lambda *args, **kwargs: None
    # Use independent event lists for each trial; never call scan_logs.main().
    out.mkdir(parents=True, exist_ok=True)
    raw_path = out / 'raw_results.csv'
    rows = []
    for scenario in ('matched', 'unmatched', 'reverse'):
        for size in sizes:
            for trial in range(1, runs + 1):
                suricata, zeek = synthesize(size, scenario, seed + trial)
                expected = 0 if scenario == 'unmatched' else size
                tracemalloc.start()
                start = time.perf_counter_ns()
                result = core.correlate_events(suricata, zeek)
                elapsed = (time.perf_counter_ns() - start) / 1e6
                _, peak = tracemalloc.get_traced_memory()
                tracemalloc.stop()
                actual = len(result)
                correct = actual == expected and (scenario != 'unmatched' or len(suricata) == size)
                row = dict(timestamp_utc=datetime.now(timezone.utc).isoformat(), scenario=scenario,
                           batch_size=size, trial=trial, duration_ms=round(elapsed, 4),
                           events_per_sec=round(size / (elapsed / 1000), 2) if elapsed else 0,
                           expected_matches=expected, actual_matches=actual, correct=correct,
                           peak_memory_kib=round(peak / 1024, 2), notes='synthetic; isolated correlation only')
                rows.append(row)
                print(f'{scenario:9} n={size:6} trial={trial:3} {elapsed:9.2f} ms matches={actual}/{expected} {"PASS" if correct else "FAIL"}', flush=True)
    with raw_path.open('w', newline='', encoding='utf-8') as f:
        w = csv.DictWriter(f, fieldnames=FIELDS); w.writeheader(); w.writerows(rows)
    with (out / 'summary.csv').open('w', newline='', encoding='utf-8') as f:
        names = ['scenario','batch_size','trials','correct_trials','mean_ms','median_ms','stdev_ms','min_ms','max_ms','mean_events_per_sec','mean_peak_memory_kib']
        w = csv.DictWriter(f, fieldnames=names); w.writeheader()
        for scenario in ('matched', 'unmatched', 'reverse'):
            for size in sizes:
                group = [r for r in rows if r['scenario'] == scenario and r['batch_size'] == size]
                d = [r['duration_ms'] for r in group]
                w.writerow(dict(scenario=scenario,batch_size=size,trials=len(group),correct_trials=sum(r['correct'] for r in group),
                                mean_ms=round(statistics.mean(d),4),median_ms=round(statistics.median(d),4),
                                stdev_ms=round(statistics.stdev(d),4) if len(d)>1 else 0,
                                min_ms=min(d),max_ms=max(d),
                                mean_events_per_sec=round(statistics.mean(r['events_per_sec'] for r in group),2),
                                mean_peak_memory_kib=round(statistics.mean(r['peak_memory_kib'] for r in group),2)))
    metadata = dict(benchmark='B01 correlation-only', created_utc=datetime.now(timezone.utc).isoformat(),
                    trials_per_scenario_size=runs, batch_sizes=sizes, scenarios=['matched','unmatched','reverse'],
                    project_root=str(root.resolve()), limitations=[
                        'Synthetic records, not live attacks', 'No network detection latency or firewall response measured',
                        'Throughput means Suricata alerts examined per second in correlation only',
                        'tracemalloc measures Python-tracked allocations, not total process RSS',
                        'Uses actual correlate_events implementation with store_pending disabled',
                        'Run environment and background load affect timing'])
    (out / 'metadata.json').write_text(json.dumps(metadata, indent=2), encoding='utf-8')
    print(f'\nSaved {raw_path}, {out / "summary.csv"}, and metadata.json')

if __name__ == '__main__':
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--project-root', type=Path, default=Path('.'))
    ap.add_argument('--output', type=Path, default=Path('benchmark_results'))
    ap.add_argument('--runs', type=int, default=5, help='Pilot: 5; full benchmark: 30')
    ap.add_argument('--sizes', type=int, nargs='+', default=[100, 500, 1000])
    ap.add_argument('--seed', type=int, default=2026)
    args = ap.parse_args()
    if args.runs < 1 or not args.sizes or any(x < 1 for x in args.sizes):
        ap.error('runs and sizes must be positive')
    run(args.project_root, args.output, args.runs, args.sizes, args.seed)
