import json
import os
import time
from collections import defaultdict

ip_event_count = defaultdict(int)
ALLOWLIST = []

INPUT_FILE = "./correlated_events.jsonl"
NATIVE_FILE = "./native_events.jsonl"      # Jason's second file
OUTPUT_FILE = "./triaged_events.jsonl"
CRITICAL_FILE = "./critical_events.jsonl"


def normalizeNative(event):
    """Convert native event fields to match what triageEvent expects."""
    # native events use source_ip, we need src_ip
    event["src_ip"] = event.get("source_ip")

    # assign severity based on action result
    if event.get("result") == "failure":
        event["suricata_severity"] = 2   # treat failed logins as high
    else:
        event["suricata_severity"] = 3   # everything else is low

    # if it came from SSH, mark port 22
    process = event.get("process", "").lower()
    if "ssh" in process:
        event["dst_port"] = 22
    else:
        event["dst_port"] = 0

    return event


def triageEvent(event):
    score = 0
    reasons = []

    if event.get("src_ip") in ALLOWLIST:
        event["score"] = 0
        event["priority"] = "low"
        event["reason"] = "Source IP is allowlisted"
        event["is_critical"] = False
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
    elif dst_port in [80, 443]:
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

    event["score"] = score
    event["priority"] = priority
    event["reason"] = ", ".join(reasons)
    event["is_critical"] = priority == "critical"

    return event


def readNewLines(filepath, offset):
    """Read only new lines from a file since last check."""
    if not os.path.exists(filepath):
        return [], offset
    with open(filepath, "r", encoding="utf-8") as f:
        f.seek(offset)
        lines = f.readlines()
        offset = f.tell()
    return lines, offset


def processLines(lines, out, critical):
    """Score each line and write to output files."""
    for line in lines:
        line = line.strip()
        if line:
            event = json.loads(line)
            triaged = triageEvent(event)
            out.write(json.dumps(triaged) + "\n")
            out.flush()
            if triaged["is_critical"]:
                critical.write(json.dumps(triaged) + "\n")
                critical.flush()


def run():
    correlated_offset = 0
    native_offset = 0

    while True:
        correlated_lines, correlated_offset = readNewLines(INPUT_FILE, correlated_offset)
        native_lines, native_offset = readNewLines(NATIVE_FILE, native_offset)

        # normalize native events before scoring
        native_lines_parsed = []
        for line in native_lines:
            line = line.strip()
            if line:
                event = json.loads(line)
                event = normalizeNative(event)
                native_lines_parsed.append(json.dumps(event))

        all_lines = correlated_lines + native_lines_parsed

        if not all_lines:
            time.sleep(0.5)
            continue

        with open(OUTPUT_FILE, "a", encoding="utf-8") as out, \
             open(CRITICAL_FILE, "a", encoding="utf-8") as critical:
            processLines(all_lines, out, critical)


if __name__ == "__main__":
    run()
