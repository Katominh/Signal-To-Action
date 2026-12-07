from datetime import datetime, timezone
import re


def parse_auth_line(line):
    """Parse a single syslog line from auth.log into the native-event schema."""
    match = re.match(
        r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+(?P<hostname>\S+)\s+(?P<process>\S+)\[(?P<pid>\d+)\]:\s+(?P<message>[^\r\n]*)$",
        line
    )
    if not match:
        return None

    # Extract into dict
    fields = match.groupdict()

    # Convert time str to datetime obj
    local_now = datetime.now().astimezone()
    time = datetime.strptime(
        f"{fields['month']} {fields['day']} {fields['time']} {local_now.year}",
        "%b %d %H:%M:%S %Y",
    )
    time = time.replace(year=local_now.year, tzinfo=local_now.tzinfo)

    # Extract source IP
    scr_ip = re.search(r"\bfrom (\S+) ", fields['message'])
    scr_ip = scr_ip.group(1) if scr_ip else None

    # Extract user
    user = re.search(r"(?:\bfor (?:invalid user |user )|user )([A-Za-z0-9_.@-]+)", fields['message'])
    user = user.group(1) if user else None

    # Extract action
    if "Failed password" in fields["message"]:
        action = "authentication_failed"
        result = "failure"
    elif "Accepted " in fields["message"]:
        action = "authentication_succeeded"
        result = "success"
    elif "session opened" in fields["message"]:
        action = "session_opened"
        result = "success"
    else:
        action = "auth_event"
        result = "unknown"

    return {
        "time_utc": time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "auth",
        "host": fields["hostname"],
        "process": fields["process"],
        "pid": int(fields["pid"]),
        "user": user,
        "source_ip": scr_ip,
        "action": action,
        "result": result,
        "record_type": None,
        "audit_id": None,
        "details": None,
        "line": line
    }


def parse_audit_line(line):
    """Parse one Linux audit log record into the shared native-event schema."""
    audit_message = re.search(
        r"\bmsg=audit\((?P<timestamp>\d+(?:\.\d+)?):(?P<serial>\d+)\):",
        line,
    )
    if not audit_message:
        return None

    # Extract each audit message field --> dict
    matches = re.finditer(
        r'(?P<key>\w+)=(?:"(?P<quoted_val>(?:\\.|[^"\\])*)"|(?P<val>\S+))',
        line,
    )
    fields = {}
    for match in matches:
        key = match.group("key")
        value = match.group("quoted_val")
        if value is None:
            value = match.group("val")
        fields[key] = value

    # Extract & convert time
    time = datetime.fromtimestamp(
        float(audit_message.group("timestamp")),
        tz=timezone.utc,
    )

    # Extract info
    host = fields.get("node") or fields.get("hostname")
    process = fields.get("comm") or fields.get("exe")
    pid = int(fields["pid"]) if fields.get("pid", "").isdigit() else None
    user = fields.get("acct") or fields.get("user") or fields.get("auid") or fields.get("uid")
    action = fields.get("type", "audit_event").lower()

    # Get success/failure
    success_value = (fields.get("success") or fields.get("res") or "").lower()
    if success_value in ("yes", "1", "true", "success"):
        result = "success"
    elif success_value in ("no", "0", "false", "failed", "failure"):
        result = "failure"
    else:
        result = "unknown"

    return {
        "time_utc": time.isoformat().replace("+00:00", "Z"),
        "source": "audit",
        "host": host,
        "process": process,
        "pid": pid,
        "user": user,
        "source_ip": fields.get("addr"),
        "action": action,
        "result": result,
        "record_type": fields.get("type"),
        "audit_id": audit_message.group("serial"),
        "details": fields,
        "line": line
    }


