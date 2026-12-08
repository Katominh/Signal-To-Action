# B03 — Honeypot Detection Benchmark

Tests the **actual** `triage_alert/honeypot.py` HTTP handler on `127.0.0.1` with a temporary working directory, without starting the normal honeypot or altering firewall rules.

## Run on Ubuntu

Extract this ZIP into the Signal-To-Action repository root, then:

```bash
cd ~/Signal-To-Action
python3 signal_to_action_b03/benchmark_b03.py --project-root . --output signal_to_action_b03/results
```

The default pilot runs **25 trials**: five request counts (1, 4, 5, 8, 12), repeated five times. It checks HTTP 200 responses, whether every request was logged, and whether the fifth and subsequent requests generate critical alerts. The original code emits a critical event for **every request after the fourth**, not just the fifth.

## Send for analysis

Upload `results/raw_results.csv`, `results/summary.csv`, and `results/metadata.json`. **Keep failed trials.** If tests fail because your module's output filenames differ from those previously reviewed, share the error text and we can adapt the harness without modifying the application.

## Boundaries

The benchmark sends a small number of harmless requests to an ephemeral **localhost** listener. It does not generate external traffic, modify `iptables`, run the production server, or touch application log files. It measures handler response latency, **not** end-to-end automated blocking time. The benchmark refuses to run if obvious absolute system paths appear in the honeypot source.
