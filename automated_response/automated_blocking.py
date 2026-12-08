
# File:
# Author: Rion Miyazaki
# Date: November 30, 2026
# Description: Program implements iptable blocks based on a provided input from
# Usage: Used for every output received from the alert triage (all malicious attacks)

import json
import ipaddress
import subprocess
import sys
import time
from pathlib import Path

# Makes directory for signal-to-action
DIR = Path("/var/lib/signal-to-action")

# List of events that have already been handled
HANDLED = set()

# One hour is the IP block time limit
TIME_LIMIT = 3600

# File of currently blocked IPs
BLOCKLIST = DIR / "blocklist.txt"

# File of previously handled events
HANDLED_FILE = DIR / "handled_events.txt"

# List of IPs that must never be blocked
ALLOWLIST = [
    "127.0.0.1",
    "192.168.220.132",
    "192.168.220.2"
]


def makeDirectory():
    """Create the directory and file used to track firewall blocks."""
    try:
        DIR.mkdir(parents=True, exist_ok=True)
        BLOCKLIST.touch(exist_ok=True)
    except PermissionError:
        sys.exit("Need root (sudo)")


def load_handled():
    """Load previously handled events from disk."""
    HANDLED.clear()

    if not HANDLED_FILE.exists():
        return

    with HANDLED_FILE.open("r", encoding="utf-8") as f:
        for line in f:
            try:
                event_id = json.loads(line)

                if not isinstance(event_id, list) or len(event_id) != 4:
                    continue

                if not all(isinstance(value, (str, int)) for value in event_id):
                    continue

                HANDLED.add(tuple(event_id))

            except (json.JSONDecodeError, TypeError):
                continue


def save_handled(event_id):
    """Save a successfully handled event to disk."""
    with HANDLED_FILE.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event_id) + "\n")


def process_JSON(path="critical_events.jsonl"):
    """Read critical alerts from Stage 2 and process new events."""
    try:
        with open(path, "r", encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        print(f"Could not find {path}")
        return False

    for line in lines:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue

        # Only process critical events.
        if not event.get("is_critical"):
            continue

        # Identify each event by timestamp, source, port, and protocol.
        current_event = (
            event.get("time_utc"),
            event.get("src_ip"),
            event.get("dst_port"),
            event.get("protocol")
        )

        # Skip previously handled events.
        if current_event in HANDLED:
            continue

        # Block eligible threats and record successful actions.
        if block_ip(
            event.get("src_ip"),
            event.get("dst_port"),
            event.get("protocol")
        ):
            HANDLED.add(current_event)
            save_handled(current_event)

    return True


def block_ip(src_ip, dst_port, protocol, save=True):
    """Block eligible IPv4 traffic using iptables."""
    try:
        address = ipaddress.ip_address(src_ip)
        ip = str(address)
        port = int(dst_port)
    except (ValueError, TypeError):
        return False

    # Only IPv4 addresses are supported.
    if address.version != 4:
        return False

    # Reject unspecified, multicast, and reserved addresses.
    if (
        address.is_unspecified
        or address.is_multicast
        or address.is_reserved
    ):
        return False

    # Never block protected IP addresses.
    if ip in ALLOWLIST:
        return False

    # Validate the destination port.
    if not 1 <= port <= 65535:
        return False

    # Only TCP and UDP are supported.
    protocol = str(protocol).lower()
    if protocol not in ("tcp", "udp"):
        return False

    # Build the firewall rule.
    ip_rule = [
        "INPUT",
        "-s", ip,
        "-p", protocol,
        "--dport", str(port),
        "-j", "DROP"
    ]

    # Do not claim ownership of an existing firewall rule.
    if subprocess.run(
        ["iptables", "-C", *ip_rule],
        capture_output=True
    ).returncode == 0:
        return False

    # Insert the firewall rule.
    run = subprocess.run(
        ["iptables", "-I", *ip_rule],
        capture_output=True,
        text=True
    )

    if run.returncode != 0:
        print(f"There was an error: {run.stderr.strip()}")
        return False

    # Save newly created rules unless reloading the blocklist.
    if save:
        try:
            with BLOCKLIST.open("a") as f:
                f.write(
                    f"{ip} {port} {protocol} {int(time.time())}\n"
                )

        except OSError as e:
            print(f"Could not save firewall block: {e}")

            # Undo the firewall rule if saving fails.
            rollback = subprocess.run(
                ["iptables", "-D", *ip_rule],
                capture_output=True,
                text=True
            )

            if rollback.returncode != 0:
                print(
                    f"Could not undo firewall block: "
                    f"{rollback.stderr.strip()}"
                )

            return False

    return True


def remove_block(ip, port, protocol):
    """Remove an existing firewall block tracked by Stage 3."""
    try:
        address = ipaddress.ip_address(ip)
        ip = str(address)
        port = int(port)
        protocol = str(protocol).lower()
    except (ValueError, TypeError):
        return False

    # Reject invalid addresses, ports, and protocols.
    if (
        address.version != 4
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
        or not (1 <= port <= 65535)
        or protocol not in ("tcp", "udp")
    ):
        return False

    rule = [
        "INPUT",
        "-s", ip,
        "-p", protocol,
        "--dport", str(port),
        "-j", "DROP"
    ]

    # Only remove firewall rules tracked by Stage 3.
    tracked = False

    try:
        lines = BLOCKLIST.read_text().splitlines()
    except OSError as error:
        print(f"Unable to read blocklist: {error}")
        return False

    for line in lines:
        inputs = line.split()

        if (
            len(inputs) == 4
            and inputs[0] == ip
            and inputs[1] == str(port)
            and inputs[2] == protocol
        ):
            tracked = True
            break

    if not tracked:
        return False

    # Verify the firewall rule exists before removing it.
    check = subprocess.run(
        ["iptables", "-C", *rule],
        capture_output=True,
        text=True
    )

    if check.returncode != 0:
        print(f"Unable to verify firewall rule: {check.stderr.strip()}")
        return False

    # Remove the firewall rule.
    run = subprocess.run(
        ["iptables", "-D", *rule],
        capture_output=True,
        text=True
    )

    if run.returncode != 0:
        print(f"Unable to remove firewall rule: {run.stderr.strip()}")
        return False

    # Update the blocklist only after successful firewall removal.
    new_block_list = []

    for line in lines:
        inputs = line.split()

        if (
            len(inputs) == 4
            and inputs[0] == ip
            and inputs[1] == str(port)
            and inputs[2] == protocol
        ):
            continue

        new_block_list.append(line)

    try:
        BLOCKLIST.write_text(
            "".join(line + "\n" for line in new_block_list)
        )
    except OSError as error:
        print(f"Unable to update blocklist: {error}")
        return False

    return True


def block_time_expire():
    """Remove tracked firewall blocks after one hour."""
    current_time = time.time()

    for line in BLOCKLIST.read_text().splitlines():
        inputs = line.split()

        if len(inputs) != 4:
            continue

        ip, port, protocol, block_time = inputs

        try:
            age = current_time - float(block_time)
        except ValueError:
            continue

        # Remove expired firewall rules.
        if age >= TIME_LIMIT:
            remove_block(ip, port, protocol)


def reload_blocklist():
    """Restore previously tracked firewall rules after restarting."""
    for line in BLOCKLIST.read_text().splitlines():
        inputs = line.split()

        if len(inputs) != 4:
            continue

        ip, port, protocol, block_time = inputs
        block_ip(ip, port, protocol, save=False)


def ping_limit(rate="1/second", burst=5):
    """Limit incoming ICMP echo requests."""
    accept_rule = [
        "INPUT",
        "-p", "icmp",
        "--icmp-type", "echo-request",
        "-m", "limit",
        "--limit", rate,
        "--limit-burst", str(burst),
        "-j", "ACCEPT"
    ]

    drop_rule = [
        "INPUT",
        "-p", "icmp",
        "--icmp-type", "echo-request",
        "-j", "DROP"
    ]

    # Check whether a firewall rule already exists.
    def exists(rule):
        return subprocess.run(
            ["iptables", "-C", *rule],
            capture_output=True
        ).returncode == 0

    # Execute an iptables operation.
    def run(action, rule):
        result = subprocess.run(
            ["iptables", action, *rule],
            capture_output=True,
            text=True
        )

        if result.returncode != 0:
            print(f"There was an error: {result.stderr.strip()}")
            return False

        return True

    # Avoid adding duplicate ping limiter rules.
    if exists(accept_rule) and exists(drop_rule):
        return True

    # Ensure the ACCEPT rule comes before DROP.
    if exists(drop_rule):
        run("-D", drop_rule)

    if not exists(accept_rule) and not run("-A", accept_rule):
        return False

    return run("-A", drop_rule)

def process_unblock_requests():
    """Process dashboard unblock requests using Stage 3 privileges."""
    request_dir = Path("/var/lib/signal-to-action/unblock_requests")
    result_dir = Path("/var/lib/signal-to-action/unblock_results")

    request_dir.mkdir(parents=True, exist_ok=True)
    result_dir.mkdir(parents=True, exist_ok=True)

    for request_file in request_dir.glob("*.json"):
        try:
            request = json.loads(request_file.read_text())

            success = remove_block(
                request["ip"],
                request["port"],
                request["protocol"]
            )

            result = {
                "success": success,
                "ip": request["ip"],
                "port": request["port"],
                "protocol": request["protocol"]
            }

            # Write the result for FastAPI to read.
            result_file = result_dir / request_file.name
            result_file.write_text(json.dumps(result))

            request_file.unlink()

        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"Unblock request error: {error}")

def process_block_requests():
    """Process dashboard block requests using Stage 3 privileges."""
    request_dir = Path("/var/lib/signal-to-action/block_requests")
    result_dir = Path("/var/lib/signal-to-action/block_results")

    request_dir.mkdir(parents=True, exist_ok=True)
    result_dir.mkdir(parents=True, exist_ok=True)

    for request_file in request_dir.glob("*.json"):
        try:
            request = json.loads(request_file.read_text())

            # Use the existing Stage 3 validation and blocking logic.
            success = block_ip(
                request["ip"],
                request["port"],
                request["protocol"]
            )

            result = {
                "success": success,
                "ip": request["ip"],
                "port": request["port"],
                "protocol": request["protocol"]
            }

            result_file = result_dir / request_file.name
            result_file.write_text(json.dumps(result))
            request_file.unlink()

        except (OSError, ValueError, KeyError, TypeError) as error:
            print(f"Block request error: {error}")


if __name__ == "__main__":
    makeDirectory()

    # Restore previously handled events and firewall rules.
    load_handled()
    block_time_expire()
    reload_blocklist()

    # Keep the existing ICMP rate limiter.
    ping_limit()

    # Continuously process alerts and dashboard requests.
    while True:
        process_JSON()
        process_block_requests()
        process_unblock_requests()
        block_time_expire()
        time.sleep(1)

    
