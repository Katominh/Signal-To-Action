# Signal-To-Action emergency capability and performance evaluation

Run on Ubuntu from anywhere:

```bash
cd ~/Signal-To-Action
python3 /path/to/sta_eval/evaluate.py --repo . --out ./evaluation_results
```

Results: `evaluation_results/raw_results.csv` and `summary.json`. Send both back for analysis.

**What this does:** bounded offline tests of triage behavioral limits, triage throughput (100–50,000 events, five repetitions), and correlation under missing records, out-of-window timestamps and reverse direction. It uses a temporary working directory, does not issue iptables commands, and preserves failed cases and exceptions.

**What this does not establish:** real-world detection precision/recall, Suricata/Zeek packet capture performance, whole-pipeline throughput, or actual firewall enforcement. These require separately instrumented live lab tests. Performance timings here measure individual Python functions. RSS is process peak and not per-trial memory allocation.

**Important:** The correlation record layout is not independently verified against your current source. The script makes a best-effort match count from output fields and may flag a *benchmark schema mismatch*, not a product defect. Check the first correlation rows and share the results before using correlation accuracy in a presentation. Triage priority field also must be checked. Do not present an unexplained FAIL as proof of a product flaw.

Do not overwrite production data. This tool writes results only to the specified output directory. If a module performs side effects during import, inspect it first.
