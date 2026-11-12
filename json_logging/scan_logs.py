from datetime import datetime, timezone, timedelta
import json

def main():
    suricata_events = [parse_suricata(event) for event in read_json("suricata.json")]
    zeek_events = [parse_zeek(event) for event in read_json("zeek.json")]
    correlated = correlate_events(suricata_events, zeek_events)

    with open("../correlated_events.jsonl", "w", encoding="utf-8") as output_file:
        for event in correlated:
            output_file.write(json.dumps(event) + "\n")


def read_json(path):
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.strip():
                yield json.loads(line)


def parse_suricata(raw_event):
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
    return (
        event["protocol"],
        event["src_ip"],
        event["src_port"],
        event["dst_ip"],
        event["dst_port"]
    )


def correlate_events(suricata_events, zeek_events, window_s=2):
    zeek_key_event = {}
    correlated = []
    
    for event in zeek_events:
        zeek_key_event.setdefault(correlate_keys(event), []).append(event)

    for alert in suricata_events:
        candidates = zeek_key_event.get(correlate_keys(alert), [])
        alert_time = datetime.fromisoformat(alert["time_utc"].replace("Z", "+00:00"))

        match = None
        for connection in candidates:
            start_time = datetime.fromisoformat(connection["time_utc"].replace("Z", "+00:00"))
            duration = connection.get("zeek_duration_s") or 0
            end_time = start_time + timedelta(seconds=duration + window_s)

            if start_time - timedelta(seconds=window_s) <= alert_time <= end_time:
                match = connection
                break

        if match:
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
    
    return correlated

if __name__ == "__main__":
    main()