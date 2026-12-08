# E04/E05 bounded live evaluation

This evaluates **75 bounded localhost HTTP requests** against the already running honeypot, response latency to HTTP clients, observed propagation into JSONL files, and snapshots of process memory/CPU ticks. It does **not** measure maximum system throughput, true event loss, or detection-to-firewall latency. It makes **no firewall changes**. Existing honeypot hit counts may affect alert volume.

Run from repository root (with honeypot, scan_logs, triage and response already running):

```bash
python3 sta_e04_e05/evaluate_live.py --repo . --out sta_e04_e05/results
```

Outputs: `summary.json`, `requests.csv`, `observed_events.json`. Upload `summary.json` and `requests.csv` for analysis. `observed_events.json` may contain network identifiers and event data, so review before sharing.

The experiment uses localhost only, 5/20/50 sequential requests, and 2-second observation periods. Do not treat its request rate as pipeline processing throughput. Do not restart or clear production logs for this test.
