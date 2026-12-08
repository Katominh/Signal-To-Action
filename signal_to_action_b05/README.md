# B05 — Isolated Integration Benchmark

Tests the actual functions in `json_logging/core_functions.py`, `triage_alert/triage.py`, and `automated_response/automated_blocking.py` together. Uses synthetic benign Suricata/Zeek pairs and optionally one synthetic honeypot alert per batch. Firewall commands are mocked; production files and iptables are untouched.

## Run on Ubuntu

Extract the `signal_to_action_b05` directory inside your Signal-To-Action repository root.

```bash
cd ~/Signal-To-Action
python3 signal_to_action_b05/benchmark_b05.py --project-root . --output signal_to_action_b05/results
```

Default: 45 trials (3 scenarios × 3 sizes × 5 repetitions). Results:
- `raw_results.csv`
- `summary.csv`
- `metadata.json`

Upload all three. If any tests fail, **keep and share the failures** rather than changing your application.

## Scope

This is **function-level integration**, not a live end-to-end network benchmark. It does not start Suricata, Zeek, honeypot HTTP server, scan_logs.py, or the triage/firewall monitoring loops. It does not measure actual detection-to-enforcement latency. It validates matched event counts, triage priority, simulated rule count, and temporary blocklist entries.

No third-party Python packages required.
