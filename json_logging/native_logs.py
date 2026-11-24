from datetime import datetime, timezone
import re


def parse_auth_line(line):
    """Parse a single line from auth.log and extract dict fields from JSON."""
    match = re.match(
        r"^(?P<month>[A-Z][a-z]{2}) (?P<day>\d{1,2}) (?P<time>\d{2}:\d{2}:\d{2}) (?P<hostname>\S+) +(?P<process>\S+)\[(?P<pid>\d+)\]: (?P<message>[^\r\n]*)$",
        line
    )

    if not match:
        return None

    # Extract into dict
    fields = match.groupdict()

    # Convert time str to datetime obj
    local_now = datetime.now().astimezone()
    event_time = datetime.strptime(f"{fields['month']} {fields['day']} {fields['time']}", "%b %d %H:%M:%S")
    event_time = event_time.replace(year=local_now.year, tzinfo=local_now.tzinfo)

    # Extract source IP
    scr_ip = re.search(r"\bfrom (\S+) ", fields['message'])
    scr_ip = scr_ip.group(1) if scr_ip else None

    # Extract user
    user = re.search(r"(?:\bfor (?:invalid user |user )|user )([A-Za-z0-9_.@-]+)", fields['message'])
    user = user.group(1) if user else None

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
        "time_utc": event_time.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        "source": "auth",
        "host": fields["host"],
        "process": fields["process"],
        "pid": int(fields["pid"]) if fields["pid"] else None,
        "user": user,
        "src_ip": scr_ip,
        "action": action,
        "result": result,
        "log": line,
    }

