# B02 — Triage and Risk Classification Benchmark

Runs your real `triage_alert/triage.py` function with offline synthetic events. No network traffic or firewall operations.

## Ubuntu commands

Extract `signal_to_action_b02` into the **Signal-To-Action repository root** and run:

```bash
cd ~/Signal-To-Action
python3 signal_to_action_b02/benchmark_b02.py --project-root . --output signal_to_action_b02/results
```

Default pilot: **90 trials** (6 scenarios × 3 batch sizes × 5 repetitions). The six scenarios cover benign events, SSH failures, severity-one alerts, HTTP alerts, honeypot alerts, and repeated SSH events.

A larger optional run uses `--runs 30 --output signal_to_action_b02/results_full` (540 trials).

## Output

- `raw_results.csv`: all trials, including failures
- `summary.csv`: aggregate correctness and performance
- `metadata.json`: conditions and limitations

Send these three files for analysis. **Do not delete failed trials.**

## Important

This benchmark tests the actual `triageEvent` function but checks priorities against the previously reviewed scoring rules. If your code has changed, unexpected FAIL results may indicate changed rules rather than a bug. No application logs or offsets are modified. This is **not** an OWASP or live-attack benchmark.
