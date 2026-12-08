#!/usr/bin/env python3
"""B02: offline benchmark of Signal-To-Action's actual triageEvent function."""
import argparse
import csv
import importlib.util
import json
import random
import statistics
import sys
import time
import tracemalloc
from datetime import datetime, timezone
from pathlib import Path

SCENARIOS = ("benign", "ssh_failure", "severity_one", "http_alert", "honeypot", "repeated_ssh")
FIELDS = ("timestamp_utc", "scenario", "batch_size", "trial", "duration_ms",
          "events_per_sec", "expected_priority", "correct_events", "total_events",
          "correct", "peak_memory_kib", "error")

def load_triage(project_root):
    path = project_root.resolve() / "triage_alert" / "triage.py"
    if not path.is_file():
        raise FileNotFoundError(f"Missing {path}; specify --project-root correctly")
    spec = importlib.util.spec_from_file_location("_sta_b02_triage", path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    if not callable(getattr(module, "triageEvent", None)):
        raise RuntimeError(f"{path} does not define callable triageEvent(event)")
    if not hasattr(module, "ip_event_count") or not hasattr(module.ip_event_count, "clear"):
        raise RuntimeError("Expected triage.py to expose ip_event_count with clear()")
    return module, path

def make_event(scenario, index, seed):
    # Reserved TEST-NET addresses. No packets are sent.
    ip = "198.51.100.25" if scenario == "repeated_ssh" else f"198.51.{(index // 250) % 2 + 100}.{index % 250 + 1}"
    base = dict(source="suricata", src_ip=ip, dst_ip="203.0.113.10",
                src_port=40000 + index % 20000, dst_port=9000, protocol="tcp",
                suricata_severity=3, time_utc="2026-01-01T00:00:00Z")
    if scenario in ("ssh_failure", "repeated_ssh"):
        base.update(dst_port=22, suricata_severity=2)
    elif scenario == "severity_one":
        base.update(suricata_severity=1)
    elif scenario == "http_alert":
        base.update(dst_port=80)
    elif scenario == "honeypot":
        base.update(source="honeypot", event_type="honeypot", dst_port=8080,
                    suricata_severity=1)
    return base

def expected_priority(scenario, index):
    if scenario == "benign":
        return "low"
    if scenario == "ssh_failure":
        return "high"          # 30 severity + 20 SSH
    if scenario == "severity_one":
        return "high"          # 50 severity
    if scenario == "http_alert":
        return "low"           # 10 severity + 10 HTTP
    if scenario == "honeypot":
        return "critical"      # special case
    # repeated SSH: 1-4 => high (50), 5-9 => high (65), 10+ => critical (80)
    return "critical" if index >= 9 else "high"

def extract_priority(result, original):
    if isinstance(result, dict):
        for key in ("priority", "risk_level", "risk_priority"):
            if key in result:
                return str(result[key]).strip().lower()
    # Some implementations mutate the passed event and return None.
    for key in ("priority", "risk_level", "risk_priority"):
        if key in original:
            return str(original[key]).strip().lower()
    raise ValueError("triageEvent did not expose a priority field; inspect output schema")

def benchmark(module, scenario, size, trial, seed):
    module.ip_event_count.clear()
    # Prevent a project-specific allowlist from changing synthetic expectations.
    allowlist = getattr(module, "ALLOWLIST", None)
    old_allowlist = list(allowlist) if isinstance(allowlist, list) else None
    if old_allowlist is not None:
        module.ALLOWLIST = []
    try:
        events = [make_event(scenario, i, seed) for i in range(size)]
        # Verify expected classification for every event, not just totals.
        tracemalloc.start()
        start = time.perf_counter_ns()
        predictions = []
        for i, event in enumerate(events):
            result = module.triageEvent(event)
            predictions.append(extract_priority(result, event))
        elapsed_ms = (time.perf_counter_ns() - start) / 1_000_000
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        correct = sum(pred == expected_priority(scenario, i)
                      for i, pred in enumerate(predictions))
        return elapsed_ms, peak / 1024, correct, ""
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()
        module.ip_event_count.clear()
        if old_allowlist is not None:
            module.ALLOWLIST = old_allowlist

def run(args):
    module, path = load_triage(args.project_root)
    args.output.mkdir(parents=True, exist_ok=True)
    rows = []
    for scenario in SCENARIOS:
        for size in args.sizes:
            for trial in range(1, args.runs + 1):
                try:
                    elapsed, peak, correct, error = benchmark(module, scenario, size, trial, args.seed + trial)
                except Exception as exc:
                    elapsed, peak, correct, error = 0, 0, 0, f"{type(exc).__name__}: {exc}"
                total = size
                row = dict(timestamp_utc=datetime.now(timezone.utc).isoformat(),
                           scenario=scenario, batch_size=size, trial=trial,
                           duration_ms=round(elapsed, 4),
                           events_per_sec=round(size * 1000 / elapsed, 2) if elapsed else 0,
                           expected_priority="varies" if scenario == "repeated_ssh" else expected_priority(scenario, 0),
                           correct_events=correct, total_events=total,
                           correct=(correct == total and not error),
                           peak_memory_kib=round(peak, 2), error=error)
                rows.append(row)
                print(f"{scenario:15} n={size:5} trial={trial:2} "
                      f"correct={correct}/{total} {'PASS' if row['correct'] else 'FAIL'}"
                      + (f" [{error}]" if error else ""), flush=True)
    with (args.output / "raw_results.csv").open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(rows)
    with (args.output / "summary.csv").open("w", newline="", encoding="utf-8") as f:
        fields = ("scenario", "batch_size", "trials", "correct_trials", "total_events",
                  "correct_events", "accuracy_pct", "mean_ms", "median_ms",
                  "stdev_ms", "min_ms", "max_ms", "mean_events_per_sec",
                  "mean_peak_memory_kib")
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for scenario in SCENARIOS:
            for size in args.sizes:
                group = [r for r in rows if r["scenario"] == scenario and r["batch_size"] == size]
                valid = [r for r in group if not r["error"]]
                durations = [r["duration_ms"] for r in valid]
                count = sum(r["total_events"] for r in group)
                hits = sum(r["correct_events"] for r in group)
                w.writerow(dict(scenario=scenario, batch_size=size, trials=len(group),
                                correct_trials=sum(r["correct"] for r in group),
                                total_events=count, correct_events=hits,
                                accuracy_pct=round(100 * hits / count, 2) if count else 0,
                                mean_ms=round(statistics.mean(durations), 4) if durations else "",
                                median_ms=round(statistics.median(durations), 4) if durations else "",
                                stdev_ms=round(statistics.stdev(durations), 4) if len(durations)>1 else 0,
                                min_ms=min(durations) if durations else "",
                                max_ms=max(durations) if durations else "",
                                mean_events_per_sec=round(statistics.mean(r["events_per_sec"] for r in valid), 2) if valid else "",
                                mean_peak_memory_kib=round(statistics.mean(r["peak_memory_kib"] for r in valid), 2) if valid else ""))
    meta = dict(benchmark="B02 triage-only", created_utc=datetime.now(timezone.utc).isoformat(),
                source_file=str(path), scenarios=SCENARIOS, batch_sizes=args.sizes,
                trials_per_scenario_size=args.runs,
                limitations=[
                    "Synthetic records, not measured real-world detection accuracy",
                    "Expected priority is based on previously reviewed triage rules; mismatches require investigation",
                    "Checks output priority per event; does not evaluate every output field",
                    "Only triageEvent is timed, including Python measurement overhead",
                    "tracemalloc measures Python-managed allocations, not total RAM",
                    "Clears in-memory source-IP counts between independent trials",
                    "Does not invoke run(), read/write application logs, or modify firewall rules"])
    (args.output / "metadata.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    print(f"\nSaved results in {args.output}")
    if any(not r["correct"] for r in rows):
        print("Some checks failed; preserve the CSVs and share them for diagnosis.")
        return 1
    return 0

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--project-root", type=Path, default=Path("."))
    parser.add_argument("--output", type=Path, default=Path("signal_to_action_b02/results"))
    parser.add_argument("--runs", type=int, default=5)
    parser.add_argument("--sizes", type=int, nargs="+", default=[100, 500, 1000])
    parser.add_argument("--seed", type=int, default=2026)
    a = parser.parse_args()
    if a.runs < 1 or not a.sizes or any(s < 1 for s in a.sizes):
        parser.error("--runs and --sizes must be positive")
    sys.exit(run(a))
