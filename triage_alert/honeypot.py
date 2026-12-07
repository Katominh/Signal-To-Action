import json
from collections import defaultdict
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG_FILE = "./honeypot_events.jsonl"   # logs every attacker connection
TRIAGE_FILE = "./correlated_events.jsonl"  # feeds into triage module
PORT = 8080

# counts how many times each IP has connected
ip_hit_count = defaultdict(int)

# the fake page the attacker sees
FAKE_PAGE = """
<html>
<head><title>Admin Login</title></head>
<body>
<h2>Admin Panel</h2>
<form method="POST">
  Username: <input type="text" name="username"><br>
  Password: <input type="password" name="password"><br>
  <input type="submit" value="Login">
</form>
</body>
</html>
"""

def logEvent(src_ip, src_port, method, path, body):
    # count this IP
    ip_hit_count[src_ip] += 1
    count = ip_hit_count[src_ip]

    # build the log entry
    event = {
        "time_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "honeypot",
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_port": PORT,
        "protocol": "tcp",
        "method": method,
        "path": path,
        "data": body
    }

    # write to honeypot log
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
        f.flush()

    print(f"Logged: {src_ip} {method} {path} (hit #{count})")

    # after 5 hits from same IP, send to triage as critical
    if count >= 5:
        triage_event = {
            "time_utc": event["time_utc"],
            "source": "honeypot",
            "src_ip": src_ip,
            "src_port": src_port,
            "dst_ip": "0.0.0.0",
            "dst_port": PORT,
            "protocol": "tcp",
            "suricata_severity": 1,
            "event_type": "honeypot"
        }
        with open(TRIAGE_FILE, "a", encoding="utf-8") as f:
            f.write(json.dumps(triage_event) + "\n")
            f.flush()
        print(f"*** SENT TO TRIAGE: {src_ip} hit honeypot {count} times ***")


# this class handles every incoming HTTP request
class HoneypotHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        src_ip, src_port = self.client_address  # who connected
        logEvent(src_ip, src_port, "GET", self.path, "")
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        self.wfile.write(FAKE_PAGE.encode())  # send the fake page

    def do_POST(self):
        src_ip, src_port = self.client_address
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")  # read what they typed
        logEvent(src_ip, src_port, "POST", self.path, body)
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        self.wfile.write(FAKE_PAGE.encode())

    def log_message(self, format, *args):
        pass  # silence default server logs


def run():
    server = HTTPServer(("0.0.0.0", PORT), HoneypotHandler)
    print(f"Honeypot running on port {PORT}")
    server.serve_forever()  # keep running forever


if __name__ == "__main__":
    run()
