Testing Log



///Penetration testing (unit testing of the code from JSON\_Logging)



**\*test\_parsers.py\***

//This tests whether the parsers correctly extract fields from simulated JSON records.



Running pytest with args: \['-p', 'vscode\_pytest', '--rootdir=e:\\\\Github\_COMP3260\_Project\\\\Signal-To-Action', 'e:\\\\Github\_COMP3260\_Project\\\\Signal-To-Action\\\\pentesting\\\\test\_parsers.py::test\_parse\_suricata\_alert', 'e:\\\\Github\_COMP3260\_Project\\\\Signal-To-Action\\\\pentesting\\\\test\_parsers.py::test\_parse\_zeek\_connection']

============================= test session starts =============================

platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0

rootdir: e:\\Github\_COMP3260\_Project\\Signal-To-Action

collected 2 items



pentesting\\test\_parsers.py ..                                            \[100%]



============================== 2 passed in 0.05s ==============================

Finished running tests!



**\*test\_native\_logs.py\***

//Testing the auth and audit parsers to ensure they correctly extract relevant fields from simulated authentication and Linux audit log lines



Running pytest with args: \['-p', 'vscode\_pytest', '--rootdir=e:\\\\Github\_COMP3260\_Project\\\\Signal-To-Action', 'e:\\\\Github\_COMP3260\_Project\\\\Signal-To-Action\\\\pentesting\\\\test\_native\_logs.py::test\_parse\_audit\_syscall', 'e:\\\\Github\_COMP3260\_Project\\\\Signal-To-Action\\\\pentesting\\\\test\_native\_logs.py::test\_parse\_audit\_invalid\_line', 'e:\\\\Github\_COMP3260\_Project\\\\Signal-To-Action\\\\pentesting\\\\test\_native\_logs.py::test\_parse\_auth\_failed\_login', 'e:\\\\Github\_COMP3260\_Project\\\\Signal-To-Action\\\\pentesting\\\\test\_native\_logs.py::test\_parse\_auth\_invalid\_line']

============================= test session starts =============================

platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0

rootdir: e:\\Github\_COMP3260\_Project\\Signal-To-Action

collected 4 items



pentesting\\test\_native\_logs.py ....                                      \[100%]



============================== 4 passed in 0.07s ==============================

Finished running tests!

*test_helper_functions.py*
//Testing the helper functions to ensure they correctly read new log records from JSON and native log files and tracks file position offsets
//test_incomplete_json_line() initially failed, but it was due to a false input assumption and there was
no actual problem with the code itself. Issue got rectified after replacing the test function with better code.

Running pytest with args: ['-p', 'vscode_pytest', '--rootdir=e:\\Github_COMP3260_Project\\Signal-To-Action', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_read_new_json', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_read_only_new_json', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_incomplete_json_line', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_read_new_txt', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_missing_log_file']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
collected 5 items

pentesting\test_helper_functions.py .....                                [100%]

============================== 5 passed in 0.11s ==============================
Finished running tests!

*test_correlations.py*
//Testing the correlation of Suricata and Zeek events to ensure that matching network events are correctly identified and unmatched events remain pending
//Testing if the engine can handle reversed connection directions and events outside the correlation time window, 
as well as integration with native events from scan_logs.py

Running pytest with args: ['-p', 'vscode_pytest', '--rootdir=e:\\Github_COMP3260_Project\\Signal-To-Action', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_matching_suricata_and_zeek', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_unmatched_suricata_alert', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_reversed_connection', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_outside_time_window']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
collected 4 items

pentesting\test_correlations.py ....                                     [100%]

============================== 4 passed in 0.08s ==============================
Finished running tests!

//found an error with native events being passed into the correlate_events function but it got addressed.

//test if multiple Suricata alerts can match a single Zeek connection and that the system correctly handles multiple correlated events

Running pytest with args: ['-p', 'vscode_pytest', '--rootdir=e:\\Github_COMP3260_Project\\Signal-To-Action', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_multiple_suricata_alerts_one_zeek_connection']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
configfile: pyproject.toml
plugins: anyio-4.16.0
collected 1 item

pentesting\test_correlations.py .                                        [100%]

============================== 1 passed in 0.07s ==============================
Finished running tests!

//test if multiple Zeek connections can match a single Suricata alert and that the system correctly selects the closest connection based on timestamp

//ERROR-Test failed

//test if Suricata and Zeek ICMP events correlate correctly even without port numbers, as ICMP does not use ports

Running pytest with args: ['-p', 'vscode_pytest', '--rootdir=e:\\Github_COMP3260_Project\\Signal-To-Action', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_icmp_correlation_without_ports']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
configfile: pyproject.toml
plugins: anyio-4.16.0
collected 1 item

pentesting\test_correlations.py .                                        [100%]

============================== 1 passed in 0.05s ==============================
Finished running tests!

//test if the zeek arrives first and the suricata arrives later, the correlation engine should still match them correctly. Vice versa, if the suricata arrives first and the zeek arrives later, they should still match correctly. This ensures that the correlation engine is robust to event arrival order.

Running pytest with args: ['-p', 'vscode_pytest', '--rootdir=e:\\Github_COMP3260_Project\\Signal-To-Action', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_out_of_order_event_arrival[suricata]', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_out_of_order_event_arrival[zeek]']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
configfile: pyproject.toml
plugins: anyio-4.16.0
collected 2 items

pentesting\test_correlations.py ..                                       [100%]

============================== 2 passed in 0.07s ==============================
Finished running tests!

//test if a matched Suricata alert is not correlated again in subsequent cycles, ensuring that the system does not produce duplicate correlated events for the same alert

============================== 1 passed in 0.05s ==============================
Finished running tests!

//test if expired events are removed from pending storage, ensuring that the system does not attempt to correlate events that are too old to be relevant

Running pytest with args: ['-p', 'vscode_pytest', '--rootdir=e:\\Github_COMP3260_Project\\Signal-To-Action', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_pending_event_expiration[suricata]', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_correlations.py::test_pending_event_expiration[zeek]']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
configfile: pyproject.toml
plugins: anyio-4.16.0
collected 2 items

pentesting\test_correlations.py ..                                       [100%]

============================== 2 passed in 0.07s ==============================
Finished running tests!


*test_scan_logs.py*
//monkeypatch is a pytest feature that temporarily replaces functions or values during a test
//test the main processing loop with a mocked correlation function
//and then test it with real correlation algorithm
Running pytest with args: ['-p', 'vscode_pytest', '--rootdir=e:\\Github_COMP3260_Project\\Signal-To-Action', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_scan_logs.py::test_main_processes_logs', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_scan_logs.py::test_main_real_correlation']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
configfile: pyproject.toml
plugins: anyio-4.16.0
collected 2 items

pentesting\test_scan_logs.py ..                                          [100%]

============================== 2 passed in 0.07s ==============================
Finished running tests!

*test_helper_functions.py*
//second wave of tests to verify that the helper functions correctly save events to JSONL files and persist offsets for log sources

e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_save_output', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_save_output_appends', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_offset_persistence', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_missing_offset']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
configfile: pyproject.toml
plugins: anyio-4.16.0
collected 9 items

pentesting\test_helper_functions.py .........                            [100%]

============================== 9 passed in 0.07s ==============================
Finished running tests!

*test_helper_functions.py*
//third wave of tests to verify that the main processing loop correctly reads new events, correlates them, and saves the results without duplicating previously processed events

_helper_functions.py::test_no_duplicate_events', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_restart_recovery']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
configfile: pyproject.toml
plugins: anyio-4.16.0
collected 11 items

pentesting\test_helper_functions.py ...........                          [100%]

============================= 11 passed in 0.11s ==============================
Finished running tests!

*test_helper_functions.py*
//fourth wave of tests to check that if a log is truncated, the reader correctly detects this and processes new events without skipping any,
ensuring that the system can recover from unexpected log file changes
//for linux native text logs, verify that if a log is truncated, the reader correctly detects this and processes new events without skipping any,
ensuring that the system can recover from unexpected log file changes

//ERROR-2 Tests failed initially
//These tests handle log truncation for zeek and suricata. Linux auth and audit

//test that if a log file is missing when the reader attempts to read it, the system does not crash and can successfully process new events once the log reappears

Running pytest with args: ['-p', 'vscode_pytest', '--rootdir=e:\\Github_COMP3260_Project\\Signal-To-Action', 'e:\\Github_COMP3260_Project\\Signal-To-Action\\pentesting\\test_helper_functions.py::test_log_reappears_after_missing']
============================= test session starts =============================
platform win32 -- Python 3.14.5, pytest-9.2.0, pluggy-1.7.0
rootdir: e:\Github_COMP3260_Project\Signal-To-Action
configfile: pyproject.toml
plugins: anyio-4.16.0
collected 1 item

pentesting\test_helper_functions.py .                                    [100%]

============================== 1 passed in 0.07s ==============================
Finished running tests!

//test that if a log file is rotated (renamed and replaced), the reader correctly detects this and processes new events from the replacement file without skipping any

//ERROR-Test failed

//test that if a native text log file is rotated (renamed and replaced), the reader correctly detects this and processes new events from the replacement file without skipping any

//ERROR-Test failed
