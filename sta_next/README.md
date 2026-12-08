# E02 — Log recovery and firewall scaling
Run from the Signal-To-Action repository root:

    python3 sta_next/evaluate_next.py --repo . --out sta_next/results

Outputs: `sta_next/results/raw_results.csv` and `summary.json`.

This runs in a temporary directory and mocks `block_ip` and `save_handled` to avoid changing iptables or persistent block records. It tests log append, rotation, truncation, partial lines, repeated scans of growing critical logs, and event ID collisions. It may expose failures. This is not an end-to-end or real enforcement test. Preserve results unchanged.
