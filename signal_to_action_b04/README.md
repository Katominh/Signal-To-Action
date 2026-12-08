# B04 — Automated Firewall Response (isolated benchmark)

This tests the real `automated_response/automated_blocking.py` `block_ip` and `remove_block` functions with a **simulated iptables command runner**. No real firewall changes are made. It does not send packets or test the live network.

## Run on Ubuntu

Extract `signal_to_action_b04` into the root of the Signal-To-Action repository. Then:

```bash
cd ~/Signal-To-Action
python3 signal_to_action_b04/benchmark_b04.py --project-root . --output signal_to_action_b04/results
```

The default test runs **35 trials**: seven scenarios × five repetitions. Scenarios: valid block, duplicate block, unblock, allowlisted address, invalid address, invalid port, and invalid protocol.

The results folder contains `raw_results.csv`, `summary.csv`, and `metadata.json`. Upload all three files together. Failures are saved and should be shared, not discarded.

## Safety and interpretation

The benchmark imports your firewall module, but does not execute its `__main__` loop. Every `subprocess.run` call during each test is intercepted, checked, and simulated. Its blocklist is redirected to a temporary directory, which is removed after each trial. The module must not execute privileged operations as a side effect of import. This benchmark cannot measure actual firewall enforcement latency, and does not test expiration or dashboard request processing.

If your firewall module's API has changed, the benchmark may report errors; share the output for adaptation rather than modifying production code.
