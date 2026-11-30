# File: scan_logs.py
# Author: Jason
# Date:
# Description:
# Usage:

from datetime import datetime, timezone, timedelta
import json, logging, time

logger = logging.getLogger(__name__)

def main():
    pending_suricata = load_pending("suricata")
    pending_zeek = load_pending("zeek")

    while True:
        # Tail and read Suricata & Zeek events from JSON logs
        # These are supposed log locations for Suricata and Zeek, haven't been tested yet
        suricata_raw, suricata_offset = next(read_new_json("/var/log/suricata/eve.json", load_offset("suricata")))
        zeek_raw, zeek_offset = next(read_new_json("/var/log/zeek/conn.log", load_offset("zeek")))

        # If no event --> wait
        if not suricata_raw and not zeek_raw:
            time.sleep(0.5)
            continue

        # Parse and retain new events
        pending_suricata.extend(parse_suricata(event) for event in suricata_raw)
        pending_zeek.extend(parse_zeek(event) for event in zeek_raw)

        # Combine Suricata & Zeek into 1 correlated list of events
        correlated = correlate_events(pending_suricata, pending_zeek)

        # Store results
        with open("./correlated_events.jsonl", "a", encoding="utf-8", buffering=1) as f:
            for event in correlated:
                f.write(json.dumps(event) + "\n")
                f.flush()

        # Store new offsets
        store_offset("suricata", suricata_offset)
        store_offset("zeek", zeek_offset)


def store_offset(ids, offset):
    """Store the last read offset to offsets.txt for a specific ids."""
    offsets = {}

    # Read existing offsets
    try:
        with open("./offsets.txt", "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    line_ids, line_offset = line.strip().split(":")
                    offsets[line_ids] = int(line_offset)
    except (FileNotFoundError, ValueError):
        pass

    # Update specific ids' offset
    offsets[ids] = offset

    # Write the updated offsets back to file
    with open("./offsets.txt", "w", encoding="utf-8") as f:
        for line_ids, line_offset in offsets.items():
            f.write(f"{line_ids}:{line_offset}\n")


def load_offset(ids):
    """Load the last read offset from offsets.txt."""
    try:
        with open("./offsets.txt", "r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    line_ids, line_offset = line.strip().split(":")
                    if line_ids == ids:
                        return int(line_offset)
    except (FileNotFoundError, ValueError):
        return 0
    return 0


def store_pending(ids, events):
    """Store the pending events for a specific ids."""
    with open(f"./pending_{ids}.jsonl", "w", encoding="utf-8") as f:
        for event in events:
            f.write(json.dumps(event) + "\n")


def load_pending(ids):
    """Load the pending events for a specific ids."""
    try:
        with open(f"./pending_{ids}.jsonl", "r", encoding="utf-8") as f:
            events = []
            for line_number, line in enumerate(f, start=1):
                if not line.strip():
                    continue
                try:
                    events.append(json.loads(line))
                except json.JSONDecodeError as error:
                    logger.warning(
                        "Skipping malformed pending JSON in %s at line %d: %s",
                        f.name,
                        line_number,
                        error.msg,
                    )
            return events
    except FileNotFoundError:
        return []


def read_new_json(path, offset):
    """Read a JSON file from a specific byte offset and yield each line as a dict."""
    events = []
    new_offset = offset

    try:
        with open(path, encoding="utf-8") as f:
            f.seek(offset)

            while True:
                line_start = f.tell()
                line = f.readline()

                if not line:
                    break

                if not line.endswith("\n"):
                    f.seek(line_start)
                    break

                if line.strip():
                    try:
                        events.append(json.loads(line))
                    except json.JSONDecodeError as error:
                        logger.warning("Skipping malformed JSON in %s at byte offset %d: %s", path, line_start, error.msg)
                new_offset = f.tell()

    except FileNotFoundError:
        yield [], offset
        return

    yield events, new_offset

def parse_suricata(raw_event):
    """Extract relevant fields from a Suricata event."""
    alert = raw_event.get("alert", {})
    event = {
        "time_utc": raw_event.get("timestamp"),
        "source": "suricata",
        "src_ip": raw_event.get("src_ip"),
        "src_port": raw_event.get("src_port"),
        "dst_ip": raw_event.get("dest_ip"),
        "dst_port": raw_event.get("dest_port"),
        "protocol": raw_event.get("proto", "").lower(),
        "suricata_signature": alert.get("signature"),
        "suricata_severity": alert.get("severity"),
    }
    return event


def parse_zeek(raw_event):
    """Extract relevant fields from a Zeek event."""

    # Convert time to ISO 8601 format with 'Z' for UTC
    time_utc = datetime.fromtimestamp(float(raw_event["ts"]), tz=timezone.utc).isoformat().replace("+00:00", "Z")
    event = {
        "time_utc": time_utc,
        "source": "zeek",
        "src_ip": raw_event.get("id.orig_h"),
        "src_port": raw_event.get("id.orig_p"),
        "dst_ip": raw_event.get("id.resp_h"),
        "dst_port": raw_event.get("id.resp_p"),
        "protocol": raw_event.get("proto", "").lower(),
        "zeek_service": raw_event.get("service"),
        "zeek_duration_s": raw_event.get("duration"),
        "zeek_orig_bytes": raw_event.get("orig_bytes"),
        "zeek_resp_bytes": raw_event.get("resp_bytes")
    }
    return event


def correlate_keys(event):
    """Generate a tuple of keys for correlating events based on protocol & connection details."""
    return (
        event["protocol"],
        event["src_ip"],
        event["src_port"],
        event["dst_ip"],
        event["dst_port"]
    )


def reverse_correlate_keys(event):
    """Same as correlate_keys, but with source and destination swapped."""
    return (
        event["protocol"],
        event["dst_ip"],
        event["dst_port"],
        event["src_ip"],
        event["src_port"]
    )


def correlate_events(suricata_events, zeek_events, window_s=5):
    """Correlate pending events and remove alerts after they are emitted."""
    zeek_key_event = {}
    correlated = []
    matched_alert_ids = set()

    # Remove old Zeek events >5 minutes from latest one
    current = datetime.now(timezone.utc)
    buffer_time = timedelta(seconds=300) # 5 minutes buffer
    remainings = []
    for event in zeek_events:
        duration = event.get("zeek_duration_s") or 0
        event_time = convert_time(event["time_utc"])
        if current - event_time <= buffer_time + timedelta(seconds=duration):
            remainings.append(event)
    zeek_events[:] = remainings

    # Group Zeek events by their correlation keys
    for event in zeek_events:
        zeek_key_event.setdefault(correlate_keys(event), []).append(event)
        zeek_key_event.setdefault(reverse_correlate_keys(event), []).append(event)

    # Correlate Suricata alerts with Zeek events
    for alert in suricata_events:
        candidates = zeek_key_event.get(correlate_keys(alert), [])
        alert_time = convert_time(alert["time_utc"])

        match = None
        for connection in candidates:
            start_time = convert_time(connection["time_utc"])
            duration = connection.get("zeek_duration_s") or 0
            end_time = start_time + timedelta(seconds=duration + window_s)

            if start_time - timedelta(seconds=window_s) <= alert_time <= end_time:
                match = connection
                break

        # If match found --> Combine Suricata & Zeek into 1
        if match:
            matched_alert_ids.add(id(alert))
            correlated.append({
                "time_utc": alert["time_utc"],
                "sources": ["suricata", "zeek"],
                "src_ip": alert["src_ip"],
                "src_port": alert["src_port"],
                "dst_ip": alert["dst_ip"],
                "dst_port": alert["dst_port"],
                "protocol": alert["protocol"],
                "suricata_signature": alert.get("suricata_signature"),
                "suricata_severity": alert.get("suricata_severity"),
                "zeek_service": match.get("zeek_service"),
                "zeek_duration_s": match.get("zeek_duration_s"),
                "zeek_orig_bytes": match.get("zeek_orig_bytes"),
                "zeek_resp_bytes": match.get("zeek_resp_bytes"),
            })

    # Remove matched Suricata alerts from the pending list
    remainings = []
    for alert in suricata_events:
        if id(alert) not in matched_alert_ids:
            remainings.append(alert)
    suricata_events[:] = remainings

    # Remove old Suricata alerts >5 minutes from latest one
    remainings = []
    for alert in suricata_events:
        alert_time = convert_time(alert["time_utc"])
        if current - alert_time <= buffer_time:
            remainings.append(alert)
    suricata_events[:] = remainings

    # Store the updated pending events back to their respective files
    store_pending("suricata", suricata_events)
    store_pending("zeek", zeek_events)
    return correlated


def convert_time(iso_time):
    """Convert ISO 8601 time string to a datetime object."""
    return datetime.fromisoformat(iso_time.replace("Z", "+00:00"))

if __name__ == "__main__":
    main()