"""Continuous evaluation loop for correlating network security logs."""

import time
from .native_logs import parse_auth_line, parse_audit_line
from .core_functions import correlate_events, parse_suricata, parse_zeek
from .helper_functions import (
    save_output,
    load_offset,
    store_offset,
    load_pending,
    read_new_json,
    read_new_txt
)

JSON_EVENT_STREAM = "./correlated_events.jsonl"
NATIVE_LOG_STREAM = "./native_events.jsonl"


def main():
    """Continuously read, correlate, and persist Suricata and Zeek events."""
    pending_suricata = load_pending("suricata")
    pending_zeek = load_pending("zeek")
    
    while True:
        # Tail Suricata & Zeek events from JSON logs
        # These are supposed log locations for Suricata and Zeek, haven't been tested yet
        suricata_raw, suricata_offset = next(read_new_json("/var/log/suricata/eve.json", load_offset("suricata")))
        zeek_raw, zeek_offset = next(read_new_json("/var/log/zeek/conn.log", load_offset("zeek")))

        # Tail auth & Linux audit logs
        auth_raw, auth_offset = next(read_new_txt("/var/log/auth.log", load_offset("auth")))
        audit_raw, audit_offset = next(read_new_txt("/var/log/audit/audit.log", load_offset("audit")))

        # If no event --> wait
        if not suricata_raw and not zeek_raw and not auth_raw and not audit_raw:
            time.sleep(0.5)
            continue

        # Parse and retain new events
        pending_suricata.extend(parse_suricata(event) for event in suricata_raw)
        pending_zeek.extend(parse_zeek(event) for event in zeek_raw)
        pending_native = []
        for line in auth_raw:
            event = parse_auth_line(line)
            if event is not None:
                pending_native.append(event)
        for line in audit_raw:
            event = parse_audit_line(line)
            if event is not None:
                pending_native.append(event)

        correlated = correlate_events(pending_suricata, pending_zeek, pending_native)

        # Keep network JSON events & native records
        save_output(JSON_EVENT_STREAM, correlated)
        save_output(NATIVE_LOG_STREAM, pending_native)

        # Store new offsets
        store_offset("suricata", suricata_offset)
        store_offset("zeek", zeek_offset)
        store_offset("auth", auth_offset)
        store_offset("audit", audit_offset)


if __name__ == "__main__":
    main()