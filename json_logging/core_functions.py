"""Event parsing and correlation logic for Suricata and Zeek logs."""

from datetime import datetime, timedelta, timezone
from .helper_functions import convert_time, store_pending



def parse_suricata(raw_event):
    """Extract relevant fields from a Suricata event."""
    alert = raw_event.get("alert", {})
    protocol = raw_event.get("proto", "").lower()

    # ICMP uses type and code instead of TCP/UDP ports.
    if protocol in ("icmp", "ipv6-icmp"):
        src_port = raw_event.get("icmp_type")
        dst_port = raw_event.get("icmp_code")
    else:
        src_port = raw_event.get("src_port")
        dst_port = raw_event.get("dest_port")

    return {
        "time_utc": raw_event.get("timestamp"),
        "source": "suricata",
        "src_ip": raw_event.get("src_ip"),
        "src_port": src_port,
        "dst_ip": raw_event.get("dest_ip"),
        "dst_port": dst_port,
        "protocol": protocol,
        "suricata_signature": alert.get("signature"),
        "suricata_severity": alert.get("severity"),
    }



def parse_zeek(raw_event):
    """Extract relevant fields from a Zeek event."""
    time_utc = datetime.fromtimestamp(float(raw_event["ts"]), tz=timezone.utc).isoformat().replace("+00:00", "Z")

    return {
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
        "zeek_resp_bytes": raw_event.get("resp_bytes"),
    }


def correlate_keys(event):
    """Generate a connection key based on the protocol."""

    # ICMP has message types and codes rather than transport ports.
    if event["protocol"] == "icmp":
        return (
            event["protocol"],
            event["src_ip"],
            event["dst_ip"],
        )

    return (
        event["protocol"],
        event["src_ip"],
        event["src_port"],
        event["dst_ip"],
        event["dst_port"],
    )


def reverse_correlate_keys(event):
    """Generate a connection key with source and destination swapped."""

    if event["protocol"] == "icmp":
        return (
            event["protocol"],
            event["dst_ip"],
            event["src_ip"],
        )

    return (
        event["protocol"],
        event["dst_ip"],
        event["dst_port"],
        event["src_ip"],
        event["src_port"],
    )


def correlate_events(suricata_events, zeek_events, window_s=5):
    """Correlate pending events and remove events after they are emitted."""
    zeek_key_event = {}
    correlated = []
    matched_alert_ids = set()

    current = datetime.now(timezone.utc)
    buffer_time = timedelta(seconds=300) # Arbitrary

    # Remove old Zeek events >5 minutes from latest one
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
    suricata_events[:] = [
        alert for alert in suricata_events if id(alert) not in matched_alert_ids
    ]

    # Remove old Suricata events >5 minutes from latest one
    remainings = []
    for alert in suricata_events:
        alert_time = convert_time(alert["time_utc"])
        if current - alert_time <= buffer_time:
            remainings.append(alert)
    suricata_events[:] = remainings

    store_pending("suricata", suricata_events)
    store_pending("zeek", zeek_events)
    return correlated
