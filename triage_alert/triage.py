
import json
import os
import time
from collections import defaultdict

ip_event_count = defaultdict(int)
ALLOWLIST = []

INPUT_FILE = "./correlated_events.jsonl"
NATIVE_FILE = "./native_events.jsonl"
OUTPUT_FILE = "./triaged_events.jsonl"
CRITICAL_FILE = "./critical_events.jsonl"
OFFSET_FILE = "./triage_offsets.json"


def normalizeNative(event):
    """Convert native events into the format expected by triageEvent."""
    src_ip = event.get("source_ip")
    event["src_ip"] = src_ip if src_ip not in (None, "", "?") else None

    # Use Auditd's result when the normalized result is unknown.
    result = event.get("result")
    if result == "unknown" and event.get("source") == "audit":
        audit_result = (event.get("details") or {}).get("res", "")
        result = audit_result.strip("'\"")

    event["suricata_severity"] = 2 if result in ("failure", "failed") else 3

    # Identify SSH events and assign their destination port and protocol.
    process = str(event.get("process") or "").lower()

    if "ssh" in process:
        event["dst_port"] = 22
        event["protocol"] = "tcp"
    else:
        event["dst_port"] = 0

    return event


def triageEvent(event):
    """Calculate an event's risk score and priority."""
    score = 0
    reasons = []

    # Treat honeypot threshold alerts as critical.
    if event.get("source") == "honeypot" and event.get("event_type") == "honeypot":
        event["score"] = 100
        event["priority"] = "critical"
        event["reason"] = "Honeypot hit threshold reached"
        event["is_critical"] = True
        return event

    if event.get("src_ip") in ALLOWLIST:
        event.update({
            "score": 0,
            "priority": "low",
            "reason": "Source IP is allowlisted",
            "is_critical": False
        })
        return event

    severity = event.get("suricata_severity")
    if severity == 1:
        score += 50
        reasons.append("Critical alert")
    elif severity == 2:
        score += 30
        reasons.append("High alert")
    elif severity == 3:
        score += 10
        reasons.append("Low alert")

    dst_port = event.get("dst_port")
    if dst_port == 22:
        score += 20
        reasons.append("SSH port targeted")
    elif dst_port in (80, 443):
        score += 10
        reasons.append("Web port targeted")

    src_ip = event.get("src_ip")
    if src_ip:
        ip_event_count[src_ip] += 1
        count = ip_event_count[src_ip]

        if count >= 10:
            score += 30
            reasons.append(f"Source IP seen {count} times")
        elif count >= 5:
            score += 15
            reasons.append(f"Source IP seen {count} times")

    if score <= 20:
        priority = "low"
    elif score <= 40:
        priority = "medium"
    elif score <= 70:
        priority = "high"
    else:
        priority = "critical"

    event.update({
        "score": score,
        "priority": priority,
        "reason": ", ".join(reasons),
        "is_critical": priority == "critical"
    })

    return event


def readNewLines(filepath, offset):
    """Read complete new lines without losing incomplete entries."""
    if not os.path.exists(filepath):
        return [], offset

    with open(filepath, "r", encoding="utf-8", newline="\n") as file:
        if offset > os.fstat(file.fileno()).st_size:
            offset = 0

        file.seek(offset)
        lines = []

        while True:
            position = file.tell()
            line = file.readline()

            if not line:
                break

            if not line.endswith("\n"):
                file.seek(position)
                break

            lines.append(line)

        return lines, file.tell()


def saveOffsets(filepath, offsets):
    """Save processed file positions."""
    with open(filepath, "w", encoding="utf-8") as file:
        json.dump(offsets, file)


def loadOffsets(filepath):
    """Restore file positions or start from zero."""
    if not os.path.exists(filepath):
        return {"correlated": 0, "native": 0}

    with open(filepath, "r", encoding="utf-8") as file:
        return json.load(file)


def processLines(lines, out, critical):
    """Score events and write the results."""
    for line in lines:
        if not line.strip():
            continue

        event = triageEvent(json.loads(line))
        out.write(json.dumps(event) + "\n")
        out.flush()

        if event["is_critical"]:
            critical.write(json.dumps(event) + "\n")
            critical.flush()


def run():
    """Continuously triage new network and native events."""
    offsets = loadOffsets(OFFSET_FILE)

    while True:
        correlated_lines, correlated_offset = readNewLines(
            INPUT_FILE, offsets["correlated"]
        )
        native_lines, native_offset = readNewLines(
            NATIVE_FILE, offsets["native"]
        )

        # Normalize native events before scoring.
        for index, line in enumerate(native_lines):
            native_lines[index] = json.dumps(normalizeNative(json.loads(line)))

        all_lines = correlated_lines + native_lines

        if all_lines:
            with open(OUTPUT_FILE, "a", encoding="utf-8") as out, \
                 open(CRITICAL_FILE, "a", encoding="utf-8") as critical:
                processLines(all_lines, out, critical)

        # Save positions after successful processing, including truncation.
        new_offsets = {
            "correlated": correlated_offset,
            "native": native_offset
        }

        if new_offsets != offsets:
            saveOffsets(OFFSET_FILE, new_offsets)
            offsets = new_offsets

        if not all_lines:
            time.sleep(0.5)


if __name__ == "__main__":
    run()
