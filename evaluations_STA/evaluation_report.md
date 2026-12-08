# Signal-To-Action — Consolidated Evaluation

**Evaluation date:** 8 December 2026  
**Environment:** Isolated VMware NAT lab, Ubuntu IDS VM and Kali test VM  
**Evidence:** E01 synthetic component tests; E02 synthetic reliability/scaling; E03 live honeypot/firewall verification; E04/E05 bounded localhost workload and pipeline observation.

## Executive summary

Signal-To-Action **demonstrated live automated blocking** in the lab: the Kali client accessed the honeypot successfully before the test, a DROP rule for Kali TCP/8080 was subsequently present, and a later connection timed out (curl HTTP 000). This is evidence of enforcement for the tested traffic, **not** a measured detection-to-block latency or generalized detection accuracy.

The 75-request localhost workload returned **75/75 HTTP successes** and **75 matching records in each of four pipeline files**. Matching is heuristic (source port), the files contained concurrent background events, and the result does not establish zero loss for all network traffic. Offline tests revealed a **log rotation failure**, a growing cost for full-history firewall scans, **four triage expectation disagreements**, and **18 correlation pairing test failures whose interpretation remains uncertain**.

## E01 — Synthetic correlation and triage

- **62 trials:** 36 passed, 26 failed. These are benchmark expectation outcomes, **not a detection accuracy percentage**.
- Correlation: `matched` 0/9 and `reverse_direction` 0/9 passed; `missing_zeek` 9/9 and `outside_window` 9/9 passed. Raw records show expected pair counts but observed counts of zero for 100/1,000-event cases and 1,549 for 5,000-event cases. The benchmark warns that extraction depends on the output schema; **validate the test harness before attributing the failures to the product**.
- Triage: `benign_https_first` and `honeypot_critical` passed. `benign_https_repeated`, `failed_ssh_first`, `high_severity_alert`, and `severe_alert_critical_expectation` disagreed with independently proposed expectations. These are potential risk-model/design differences, not automatically confirmed bugs.
- Triage scaling: **20/20** isolated function-level trials passed. Median throughput across those trials was **1,443,304 events/s**. This is synthetic in-memory component throughput; **do not quote it as whole-system live throughput**.

![Offline trial outcomes](offline_outcomes.png)

## E02 — Synthetic reliability and firewall processing

- **27 trials:** 26 passed, 1 failed.
- Log reader: initial read, append, incomplete final line, and truncation passed; **rotation to a larger replacement file failed**. In the failing trial, the expected replacement IDs were 200–399, but the observed output started at 261, indicating the first 61 records were skipped in this test.
- Firewall historical file scan median duration increased from **0.1145 ms at 100 records** to **44.2835 ms at 50,000 records**. This demonstrates increasing processing cost for full-history scans, not network firewall latency.
- `new_alert_after_history` also increased from **0.8754 ms at 1,000** to **43.9898 ms at 50,000** historical records. These tests simulated firewall commands; they did not install actual rules.

![Firewall scan scaling](firewall_scan_scaling.png)

## E03 — Live honeypot and firewall enforcement

**Observed sequence:** Kali initially received HTTP 200 from Ubuntu honeypot on TCP/8080; repeated bounded requests generated alerts; Ubuntu subsequently showed `-A INPUT -s 192.168.220.129/32 -p tcp -m tcp --dport 8080 -j DROP`; blocklist recorded `192.168.220.129 8080 tcp 1796715334`; Kali's follow-up `curl` reported **connection timed out after 3004 ms** and `HTTP: 000`.

**Interpretation:** successful live blocking of this specific source/destination-port combination in the isolated lab. The 3004 ms value is the curl connection timeout, **not time to detect or install a rule**. No independently synchronized first-alert and rule-install timestamps were collected.

## E04/E05 — Bounded live localhost workload and propagation

| Batch requests | Successful HTTP | Observed requests/s | HTTP p50 (ms) | HTTP p95 (ms) | HTTP p99 (ms) |
|---:|---:|---:|---:|---:|---:|
| 5 | 5/5 | 4.92 | 3.352 | 5.282 | 5.596 |
| 20 | 20/20 | 9.81 | 1.652 | 3.270 | 3.524 |
| 50 | 50/50 | 19.54 | 0.901 | 2.060 | 2.940 |

- Total **75/75 successful localhost HTTP responses**; 0 reported HTTP errors.
- **75 source-port-matched records** in each of `honeypot_events.jsonl`, `correlated_events.jsonl`, `triaged_events.jsonl`, and `critical_events.jsonl`. The correlation and triage files each contained 86 new total records, including background activity.
- Source-port matching and existing honeypot hit counters limit causal attribution; **do not claim a clean-room 100% end-to-end delivery rate**.
- All requests originated from localhost (allowlisted); therefore this test **does not measure firewall enforcement**. E03 separately tested enforcement from Kali.
- The measured throughput of **4.92, 9.81, and 19.54 HTTP requests/s** is an *offered bounded workload*, not system saturation or a capacity ceiling. The decrease in observed HTTP latency as batch size increases does not prove improved performance under higher stress because request pacing/test conditions differ.

![Observed workload](live_workload.png)

![HTTP request latency](http_latency.png)

### Process memory snapshots

| Process | Before RSS (KiB) | After RSS (KiB) | Difference (KiB) |
|---|---:|---:|---:|
| `json_logging.scan_logs` | 12,932 | 12,932 | +0 |
| `triage_alert.triage` | 10,484 | 10,484 | +0 |
| `automated_blocking.py` | 12,312 | 12,340 | +28 |
| `triage_alert.honeypot` | 18,012 | 18,084 | +72 |

These are two RSS snapshots, **not peak memory usage**, and cannot characterize sustained CPU or memory requirements.

## Verified capabilities and boundaries

| Capability / claim | Evidence-based conclusion |
|---|---|
| Honeypot accepts requests | **Verified** for 75 bounded localhost requests |
| Events flow into correlation/triage/critical files | **Observed** for 75 source-port-matched localhost requests; matching limitations apply |
| Firewall automatically blocks a test source | **Verified** in one live Kali-to-Ubuntu scenario (E03) |
| Handles incomplete lines, truncation, append | **Passed** isolated E02 scenarios |
| Correctly handles larger replacement file after rotation | **Failed** isolated E02 scenario |
| Correlation pairs forward/reverse traffic correctly | **Unresolved**: E01 benchmark pairing expectations failed; schema/test-harness validation needed |
| Triage aligns with all independent severity expectations | **No**: 4/6 E01 scenarios disagreed |
| End-to-end detection-to-block latency | **Not measured** |
| Maximum sustained throughput / loss rate under saturation | **Not measured** |
| Real-world threat precision, recall, false positive rate | **Not measured**; no labeled representative traffic corpus |

## Limitations and prioritized improvements

1. **Log rotation:** track file identity/inode in addition to byte offset; test replacement files larger and smaller than the prior offset.
2. **Correlation:** inspect actual emitted schema and validate benchmark matching before drawing conclusions about pairing correctness.
3. **Triage:** document intended scoring/priority thresholds and review the four expectation disagreements, especially repeated benign traffic.
4. **Firewall scan scaling:** avoid re-reading all historical critical events each polling cycle; track offsets or process incremental additions with robust rotation handling.
5. **Response deduplication:** review whether a key lacking source port can conflate distinct same-second events; preserve source identity as needed.
6. **Measurement:** add unique request/event IDs and timestamped detection/triage/rule-install observations for true end-to-end latency and event-loss measurements.

## Presentation-ready conclusion

> In our isolated lab, Signal-To-Action successfully logged and propagated a bounded set of honeypot requests and demonstrated automated firewall blocking against a test VM. The component benchmarks showed fast isolated processing but also revealed a reproducible log-rotation weakness and discrepancies in triage expectations. Correlation pairing test failures require validation of the benchmark schema before they can be attributed to the system. We did not measure maximum sustainable throughput, real-world detection accuracy, or end-to-end response latency. These are clear priorities for future development.

## Evidence provenance

- `summary.json`, `raw_results(5).csv`: E01 offline synthetic results.
- `summary(1).json`, `raw_results(6).csv`: E02 offline synthetic results.
- E03: terminal outputs shared during live Kali/Ubuntu verification (pre-block HTTP 200, iptables rule, blocklist entry, post-block curl timeout).
- `summary(2).json`, `requests.csv`, `observed_events.json`: E04/E05 live localhost observation.

**No test was rerun to produce this report.** All reported values come from supplied outputs, with interpretation and uncertainty identified explicitly.
