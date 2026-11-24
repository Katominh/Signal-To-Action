"""Continuous evaluation loop for correlating network security logs."""

import json, time
from .core_functions import (
    correlate_events, 
    parse_suricata, 
    parse_zeek, 
)
from .helper_functions import (
    load_offset,
    load_pending,
    read_new_json,
    store_offset,
    read_new_txt
)
from .native_logs import parse_auth_line

def main():
    """Continuously read, correlate, and persist Suricata and Zeek events."""
    pending_suricata = load_pending("suricata")
    pending_zeek = load_pending("zeek")
    pending_native = load_pending("native")
    
    while True:
        # Tail and read Suricata & Zeek events from JSON logs
        # These are supposed log locations for Suricata and Zeek, haven't been tested yet
        suricata_raw, suricata_offset = next(read_new_json("/var/log/suricata/eve.json", load_offset("suricata")))
        zeek_raw, zeek_offset = next(read_new_json("/var/log/zeek/conn.log", load_offset("zeek")))

        # Tail and read auth events from auth.log
        auth_raw, auth_offset = next(read_new_txt("/var/log/auth.log", load_offset("auth")))

        # If no event --> wait
        if not suricata_raw and not zeek_raw and not auth_raw:
            time.sleep(0.5)
            continue

        # Parse and retain new events
        pending_suricata.extend(parse_suricata(event) for event in suricata_raw)
        pending_zeek.extend(parse_zeek(event) for event in zeek_raw)
        pending_native.extend(parse_auth_line(line) for line in auth_raw)
        correlated = correlate_events(pending_suricata, pending_zeek)

        # Store results
        with open("./correlated_events.jsonl", "a", encoding="utf-8", buffering=1) as file:
            for event in correlated:
                file.write(json.dumps(event) + "\n")
                file.flush()

        # Store new offsets
        store_offset("suricata", suricata_offset)
        store_offset("zeek", zeek_offset)

if __name__ == "__main__":
    main()