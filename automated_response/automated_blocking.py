# File:
# Author: Rion Miyazaki
# Date: November 30, 2026
# Description: Program implements iptable blocks based on a provided input from
# Usage: Used for every output recieved from the alert triage (all malicious attacks)
import json
import ipaddress
import subprocess
import sys
import time
from pathlib import Path

# makes directory for signal-to-action
DIR = Path("/var/lib/signal-to-action")

# list which events from events.json have been handled
HANDLED = set()
# One hour is the ip block time limit
TIME_LIMIT = 3600

# File of currently blocked ip's
BLOCKLIST = DIR/"blocklist.txt"
# File of previously handled events
HANDLED_FILE = DIR / "handled_events.txt"

# List of IPs that must never be blocked (add ips after)
ALLOWLIST = [
    "127.0.0.1",
    "192.168.220.132"
]

# make custom iptable rule file path for suricata
def makeDirectory():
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

    # Restore valid event IDs saved during previous executions.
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


# process JSON file information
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

        # Skip events already handled during this execution.
        # Identify events using their timestamp, source, port, and protocol.
        current_event = (
            event.get("time_utc"),
            event.get("src_ip"),
            event.get("dst_port"),
            event.get("protocol")
        )

        if current_event in HANDLED:
            continue

        # Block the source IP and record successful actions.
        # Block the source IP and save successfully handled events.
        if block_ip(
            event.get("src_ip"),
            event.get("dst_port"),
            event.get("protocol")
        ):
            HANDLED.add(current_event)
            save_handled(current_event)

    return True

# Block ip function
def block_ip(src_ip, dst_port, protocol, save=True):
    # check ip address is valid
    try:
        address = ipaddress.ip_address(src_ip)
        ip = str(address)
        port = int(dst_port)
    except (ValueError, TypeError):
        return False
    # Only IPv4 addresses are supported by iptables.
    if address.version != 4:
        return False

    # Reject unspecified, multicast, and reserved addresses.
    if (
        address.is_unspecified
        or address.is_multicast
        or address.is_reserved
    ):
        return False

    # check if ip is in the ALLOWLIST
    # (i think allowlist is already filtered in earl's part, but just in case)
    if ip in ALLOWLIST:
        return False

    # check port number is valid (ranges from 0 to 65,535)
    if not 1 <= port <= 65535:
        return False

    # check protocol is tcp or udp
    protocol = str(protocol).lower()
    if protocol not in ("tcp", "udp"):
        return False

    # create ip rule list (replace with var)
    ip_rule = ["INPUT", "-s", ip, "-p", protocol, "--dport", str(port), "-j", "DROP"]

    # check if ip rule is already implemented
    if subprocess.run(["iptables", "-C",  *ip_rule], capture_output=True).returncode == 0:
        return True

    # insert rule into iptable
    run = subprocess.run (["iptables", "-I", *ip_rule], capture_output=True, text=True)

    if run.returncode != 0:
        # I don't understand printing error this way instead of exception and print(e)
        # I reached this solution after troubleshooting an error
        print (f"there was an error: {run.stderr.strip()}")
        return False

    #prevent rewriting rules when reloading blocklist
    if save:
        try:
            # Save the newly created firewall rule.
            with BLOCKLIST.open("a") as f:
                f.write(f"{ip} {port} {protocol} {int(time.time())}\n")

        except OSError as e:
            print(f"Could not save firewall block: {e}")

            # Undo the new rule if saving fails.
            rollback = subprocess.run(
                ["iptables", "-D", *ip_rule],
                capture_output=True,
                text=True
            )

            if rollback.returncode != 0:
                print(f"Could not undo firewall block: {rollback.stderr.strip()}")

            return False

    return True

# method to remove a block rule used by block_time_expire
def remove_block(ip, port, protocol):
    """Remove an existing IPv4 firewall block."""
    try:
        address = ipaddress.ip_address(ip)
        ip = str(address)
        port = int(port)
        protocol = str(protocol).lower()
    except (ValueError, TypeError):
        return False

    # Reject IPv6 and unsafe IP addresses.
    if (
        address.version != 4
        or address.is_unspecified
        or address.is_multicast
        or address.is_reserved
    ):
        return False

    rule = ["INPUT", "-s", ip, "-p", protocol, "--dport", str(port), "-j", "DROP"]
    # Only remove firewall rules tracked by Stage 3.
    tracked = False

    for line in BLOCKLIST.read_text().splitlines():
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

    # check rule exists
    if subprocess.run(["iptables", "-C", *rule], capture_output=True).returncode == 0:
        # remove iptable rule if exists
        run = subprocess.run(["iptables", "-D", *rule], capture_output=True, text=True)
        if run.returncode != 0:
            print(f"there was an error: {run.stderr.strip()}")
            return False

    # list to hold all rule input lines aside from the removed rule
    new_block_list = []
    # Remove rule input line from block list by rewriting everything but that one
    for line in BLOCKLIST.read_text().splitlines():
        inputs = line.split()
        # if the ip, port, and protocol match the removed block don't rewrite to file
        if len(inputs) == 4 and inputs[0] == ip and inputs[1] == str(port) and inputs[2] == protocol:
            continue
        new_block_list.append(line)
    # Rewrite everything to BLOCKLIST,
    # adding a \n for every line written to separate inputs
    BLOCKLIST.write_text("".join(line + "\n" for line in new_block_list))
    return True


# method to delete blocks based on time expiry
def block_time_expire():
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
        # if the time limit of 1 hour is reached for a blocked ip,
        # remove the rule from the ip table
        if age >= TIME_LIMIT:
            remove_block(ip, port, protocol)

# reload blocklist/iptable rules when restarted
def reload_blocklist():
    for line in BLOCKLIST.read_text().splitlines():
        inputs = line.split()
        # skip inncorrect inputes
        if len(inputs) != 4:
            continue
        ip, port, protocol, block_time = inputs
        block_ip(ip, port, protocol, save=False)

# def ping_limit based on assignment 6
def ping_limit(rate="1/second", burst=5):
    accept_rule = ["INPUT", "-p", "icmp", "--icmp-type", "echo-request",
                   "-m", "limit", "--limit", rate,
                   "--limit-burst", str(burst),
                   "-j", "ACCEPT"]
    drop_rule = ["INPUT", "-p", "icmp", "--icmp-type", "echo-request",
                 "-j", "DROP"]

    # checks if rule already exists in iptable
    def exists(rule):
        return subprocess.run(["iptables", "-C", *rule],
                              capture_output=True).returncode == 0

    # run iptable append, drop, or input
    def run(action, rule):
        run = subprocess.run(["iptables", action, *rule],
                                capture_output=True, text=True)
        if run.returncode != 0:
            print(f"there was an error: {run.stderr.strip()}")
            return False
        return True

    # check if both rules alsreasdy exist
    if exists(accept_rule) and exists(drop_rule):
        return True

    # ACCEPT ping limiter needs to be before the DROP rule in iptable
    # remove nad readd drop if it exists without ACCEPT before it
    if exists(drop_rule) :
        run("-D", drop_rule)

    if not exists(accept_rule) and not run("-A", accept_rule):
        return False
    return run("-A", drop_rule)

# first make iptable custom rule file if doesnt exist
# next reload previous blocklist if necessary
# next apply overall ping limit rule
# next block any new events
if __name__ == "__main__":
    makeDirectory()

    # Restore previously handled events and firewall rules.
    load_handled()
    block_time_expire()
    reload_blocklist()
    ping_limit()

    while True:
        process_JSON()
        block_time_expire()
        time.sleep(1)