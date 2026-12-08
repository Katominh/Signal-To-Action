# Signal-To-Action — B01 correlation benchmark

This package targets your repository layout:

```
Signal-To-Action/
  json_logging/
    scan_logs.py
    core_functions.py
    helper_functions.py
    native_logs.py
  triage_alert/
    triage.py
    honeypot.py
  automated_response/
    automated_blocking.py
  signal_to_action_benchmark/
    benchmark.py
```

## Run on Ubuntu

Extract the ZIP **inside the Signal-To-Action root**, replacing the old benchmark folder. From the repository root:

```bash
python3 signal_to_action_benchmark/benchmark.py --project-root . --output signal_to_action_benchmark/results
```

This runs a 45-trial pilot: 3 scenarios × 3 batch sizes × 5 repetitions.

For a 270-trial larger run (after the pilot passes):

```bash
python3 signal_to_action_benchmark/benchmark.py --project-root . --output signal_to_action_benchmark/results_full --runs 30
```

## Results

- `raw_results.csv` — one row per trial, with runtime, throughput, expected/actual matches, correctness and peak traced allocations.
- `summary.csv` — group averages, medians, standard deviations and correctness counts.
- `metadata.json` — workload configuration and measurement limitations.

Send all three results files for report analysis.

## Safety and validity

This is a synthetic, **offline** correlation-only benchmark. It imports your actual `json_logging/core_functions.py`, disables `store_pending` before running correlation, and does not launch traffic, alter the firewall, or write application logs. It does not measure end-to-end detection latency or live traffic accuracy. Its correctness check primarily tests match counts, not full field-level matching. `tracemalloc` reports Python-managed allocations, not overall RAM use. Run the benchmark while the system is otherwise relatively idle for comparable timing.

The benchmark script supports relative imports even if `json_logging` lacks `__init__.py`; you do **not** need to modify your application.
