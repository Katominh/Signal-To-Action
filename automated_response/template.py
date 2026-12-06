# File:
# Author: Rion Miyazaki
# Date: November 30, 2026
# Description: Program implements iptable blocks based on a provided input from
# Usage: Used for every output recieved from the alert triage (all malicious attacks)
import ipaddress
import subprocess
import sys
from pathlib import Path

# makes directory for signal-to-action
DIR = Path("/var/lib/signal-to-action")

# File of currently blocked ip's
BLOCKLIST = Path("blocklist.txt")
# checks if the blocklist file exists and creates one if not
if not BLOCKLIST.is_file():
    BLOCKLIST.touch()
    print("blocklist file created")
else:
    print("previous blocklist file loaded")

# List of IPs that must never be blocked (add ips after)
ALLOWLIST = []

# make custom iptable rule file path for suricata
def makeDirectory():
    try:
        DIR.mkdir(parents=True, exist_ok=True)
        BLOCKLIST.touch(exist_ok=True)
    except PermissionError:
        sys.exit("Need root (run with sudo)")

# Block ip function
def block_ip(src_ip, dst_port, protocol, save=True):
    # check ip address is valid
    try:
        ip = str(ipaddress.ip_address(src_ip))
        port = int(dst_port)
    except (ValueError, TypeError):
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
        # append the ip of created block to the BLOCKLIST
        with BLOCKLIST.open("a") as f:
            # type error fix
            f.write(f"{ip} {port} {protocol}\n")
    return True

def reload_blocklist():
    for line in BLOCKLIST.read_text().splitlines():
        inputs = line.split()
        # skip inncorrect inputes
        if len(inputs) != 3:
            continue
        ip, port, protocol = inputs
        block_ip(ip, port, protocol, save=False)
# def ping_limit (src_ip, dst_port, protocol):



    # Add ping limiter
    # iptables - A INPUT - p icmp - -icmp - type
    # echo - request - m limit - -limit 1 / s - -limit - burst 5 - j ACCEPT
    # iptables - A INPUT - p icmp - -icmp - type echo - request - j DROP


# need some sort of if statement to control which def in this code is used

if __name__ == "__main__":
    makeDirectory()
    reload_blocklist()


