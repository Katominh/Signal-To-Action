# Signal-To-Action — Consolidated Evaluation

**Evaluation date:** 8 December 2026  
**Environment:** Isolated VMware NAT lab, Ubuntu IDS VM and Kali test VM  
**Evidence:** E01–E02 offline benchmarks; E03–E06 live enforcement, workload, and timing observations; E07–E09 triage interruption and recovery; E10 controlled log rotation tests.

## Executive summary

Signal-To-Action **demonstrated live automated blocking** in the lab: the Kali client accessed the honeypot successfully before the test, a DROP rule for Kali TCP/8080 was subsequently present, and a later connection timed out (curl HTTP 000). This is evidence of enforcement for the tested traffic, **not** a measured detection-to-block latency or generalized detection accuracy.

The 75-request localhost workload returned **75/75 HTTP successes** and **75 matching records in each of four pipeline files**. Matching is heuristic (source port), the files contained concurrent background events, and the result does not establish zero loss for all network traffic. Offline tests revealed a **log rotation failure**, subsequently reproduced in E10 for both JSON and text readers; a growing cost for full-history firewall scans; **four triage expectation disagreements**; and **18 correlation pairing test failures whose interpretation remains uncertain**. E07–E09 demonstrated replay of all 13 interrupted-period events after triage restart.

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

## E06 — Alert-to-block timing observation

- Pre-block connectivity from Kali was confirmed (HTTP 200).
- A firewall monitor observed the TCP/8080 DROP rule at `2026-12-08T08:02:26.625831+00:00`; three Kali honeypot critical events were recorded with timestamps of `2026-12-08T08:02:26Z`.
- **Interpretation:** the alert timestamps and firewall observation fell within the same recorded UTC second. The critical-event timestamps have only second resolution; this was one trial and **does not establish exact alert-to-block latency or a latency percentile**.
- The approximately 14.98 seconds elapsed since monitor startup includes operator delay and **must not be interpreted as response latency**.

## E07–E09 — Interruption and backlog recovery

| Observation | Correlated records | Triaged records |
|---|---:|---:|
| Before triage stop | 61,335 | 66,965 |
| During interruption | 61,348 | 66,965 |
| After restart | 61,352 | 66,984 |

- **E07:** While triage was stopped, correlated output increased by 13 records and triaged output did not increase. After restarting triage, its output increased by 19 records. **PASS for stop/resume behavior; replay initially unproven.**
- **E08:** All 13 interrupted-period correlated events had matching identities somewhere in the triage output (13/13). This check alone could not establish when they were triaged.
- **E09:** The refined check found **0 matching events in the pre-restart triage segment** and **13 matching events in the 19 records added after restart**. **PASS: backlog replay demonstrated for all 13 tested events.**
- **Scope:** one short interruption, 13 events, composite-key matching; not evidence of lossless recovery for long outages, log rotation, or large backlogs.

![Restart recovery: interrupted events versus post-restart matches](restart_recovery.png)

## E10 — Controlled JSON/text log-rotation verification

| Test | Result | Observed behavior |
|---|---|---|
| JSON normal append | PASS | New record `[2]` read correctly |
| JSON truncation | PASS | New record `[3]` read after offset reset |
| JSON rotation, larger replacement | **FAIL** | Expected `[4, 5, 6]`; observed `[5, 6]` |
| Text rotation, larger replacement | **FAIL** | Expected `new-entry-one`, `new-entry-two`; observed `one`, `new-entry-two` |

**Confirmed defect:** `read_new_json()` and `read_new_txt()` compare saved offsets with file size, but do not track file identity. When a log is replaced with a larger file, the old offset can point into the replacement file, skipping complete records or returning a partial line. E10 used temporary files and did not modify production logs. This corroborates E02's earlier rotation failure. E10's result is **2 passed, 2 failed**, not an overall accuracy score.

![Log reader reliability: controlled E10 test outcomes](log_reader_reliability.png)

## Verified capabilities and boundaries

| Capability / claim | Evidence-based conclusion |
|---|---|
| Honeypot accepts requests | **Verified** for 75 bounded localhost requests |
| Events flow into correlation/triage/critical files | **Observed** for 75 source-port-matched localhost requests; matching limitations apply |
| Firewall automatically blocks a test source | **Verified** in one live Kali-to-Ubuntu scenario (E03) |
| Handles incomplete lines, truncation, append | **Passed** isolated E02 scenarios |
| Correctly handles larger replacement file after rotation | **Confirmed FAIL** in E02 and E10, for both JSON and text readers |
| Recovers triage backlog after short restart | **Verified** for 13/13 matched interrupted-period events in E09 |
| Alert and block observed in same UTC second | **Observed** once in E06; exact response latency unknown |
| Correlation pairs forward/reverse traffic correctly | **Unresolved**: E01 benchmark pairing expectations failed; schema/test-harness validation needed |
| Triage aligns with all independent severity expectations | **No**: 4/6 E01 scenarios disagreed |
| End-to-end detection-to-block latency | **E06:** Block observed in the same recorded second as the alert; exact latency unknown |
| Maximum sustained throughput / loss rate under saturation | **E04–E05:** 75/75 HTTP requests successful; peak observed rate 19.54 req/s; saturation not tested |
| Real-world threat precision, recall, false positive rate | **E03:** Controlled threat detected and blocked; real-world accuracy not evaluated |

## Limitations and prioritized improvements

1. **Log rotation (confirmed defect, highest priority):** track file identity/inode in addition to byte offset; test replacement files larger and smaller than the prior offset.
2. **Correlation:** inspect actual emitted schema and validate benchmark matching before drawing conclusions about pairing correctness.
3. **Triage:** document intended scoring/priority thresholds and review the four expectation disagreements, especially repeated benign traffic.
4. **Firewall scan scaling:** avoid re-reading all historical critical events each polling cycle; track offsets or process incremental additions with robust rotation handling.
5. **Response deduplication:** review whether a key lacking source port can conflate distinct same-second events; preserve source identity as needed.
6. **Measurement:** add unique request/event IDs and timestamped detection/triage/rule-install observations for true end-to-end latency and event-loss measurements.

## Presentation-ready conclusion

> In our isolated lab, Signal-To-Action successfully logged and propagated a bounded set of honeypot requests, demonstrated automated firewall blocking against a test VM, and replayed all 13 observed backlog events after a short triage restart. The component benchmarks showed fast isolated processing, but E10 confirmed log-rotation data loss in both JSON and text readers, alongside discrepancies in triage expectations. Correlation pairing test failures require validation of the benchmark schema before they can be attributed to the system. The highest observed bounded request rate was 19.54 req/s, and the block appeared within the same recorded second as its alert; saturation limits, real-world detection accuracy, and exact end-to-end response latency remain unknown. These are clear priorities for future development.

## Evidence provenance

- `summary.json`, `raw_results(5).csv`: E01 offline synthetic results.
- `summary(1).json`, `raw_results(6).csv`: E02 offline synthetic results.
- E03: terminal outputs shared during live Kali/Ubuntu verification (pre-block HTTP 200, iptables rule, blocklist entry, post-block curl timeout).
- `summary(2).json`, `requests.csv`, `observed_events.json`: E04/E05 live localhost observation.
- E06–E09: terminal timestamps, file-count snapshots, and identity matching outputs supplied during the live tests.
- E10: user-supplied code for `json_logging/helper_functions.py` and four temporary-file test outputs (2 PASS, 2 FAIL).

**No test was rerun to produce this report.** All reported values come from supplied outputs, with interpretation and uncertainty identified explicitly.
