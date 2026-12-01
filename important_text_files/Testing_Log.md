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

