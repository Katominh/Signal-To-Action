# Signal-To-Action — B01 benchmark pilot

This is the **first** isolated benchmark, not the entire planned attack suite. It tests the **actual `correlate_events()` function** with generated, labeled records, without sending attack traffic or changing firewall rules.

## Run on Ubuntu

1. Extract this folder into your project repository (alongside your Python package).
2. Open a terminal in your repository's top-level directory.
3. Run **one command**:

```bash
python3 signal_to_action_benchmark/benchmark.py --project-root . --output signal_to_action_benchmark/results
```

The default pilot runs 5 trials for each of three scenarios (matched, unmatched, reverse-direction) at 100, 500, and 1,000 records: **45 trials total**. After confirming the pilot works, a larger run is:

```bash
python3 signal_to_action_benchmark/benchmark.py --project-root . --output signal_to_action_benchmark/results_full --runs 30 --sizes 100 500 1000 5000
```

The full run performs 360 trials. It may take a while. Stop with Ctrl+C if needed. Existing results files are overwritten only inside the chosen output directory; choose a new output directory for each run you want to preserve.

## Output

- `raw_results.csv`: one row per trial, including actual timing, throughput, memory allocation, and correctness.
- `summary.csv`: grouped mean, median, standard deviation, minimum, maximum, and correctness counts.
- `metadata.json`: run settings and limitations.

## Safety and interpretation

- Does **not** modify the firewall, application logs, `offsets.txt`, or pending files. The benchmark replaces `store_pending()` with a no-op **inside its own Python process**.
- Uses generated events, not real attacks. Do **not** present this as end-to-end detection, brute-force prevention, or OWASP compliance.
- The throughput metric measures **Suricata alerts examined per second by correlation**, not full pipeline events/sec.
- `tracemalloc` records Python allocation peaks, not whole-process RAM.
- If imports fail, the project's Python package may use a different structure; share the error once so the adapter can be adjusted.
- Benchmarking the live triage and firewall stages will be a separate experiment after this pilot.
