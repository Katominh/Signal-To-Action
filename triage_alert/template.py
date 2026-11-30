from collections import defaultdict

# Tracks how many times each source IP has been seen
ip_event_count = defaultdict(int)

# Trusted IPs that will never be flagged // manually placed
ALLOWLIST = []


def triageEvent(event):
    score = 0
    reasons = []

    # Skip if IP is trusted
    if event.get("src_ip") in ALLOWLIST:
        event["score"] = 0
        event["priority"] = "low"
        event["reason"] = "Source IP is allowlisted"
        return event

    # Suricata severity (1 = most severe)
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

    # Destination port
    dst_port = event.get("dst_port")
    if dst_port == 22:
        score += 20
        reasons.append("SSH port targeted")
    elif dst_port in [80, 443]:
        score += 10
        reasons.append("Web port targeted")

    # Repeat connections from same IP
    src_ip = event.get("src_ip")
    ip_event_count[src_ip] += 1
    count = ip_event_count[src_ip]
    if count >= 10:
        score += 30
        reasons.append(f"Source IP seen {count} times")
    elif count >= 5:
        score += 15
        reasons.append(f"Source IP seen {count} times")

    # Assign priority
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

    return event