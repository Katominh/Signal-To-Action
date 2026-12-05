import json
import os
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer

LOG_FILE = "./honeypot_events.jsonl"
PORT = 8080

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
    event = {
        "time_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "source": "honeypot",
        "src_ip": src_ip,
        "src_port": src_port,
        "dst_port": PORT,
        "method": method,
        "path": path,
        "data": body
    }
    with open(LOG_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")
        f.flush()
    print(f"Logged connection from {src_ip}:{src_port} {method} {path}")


class HoneypotHandler(BaseHTTPRequestHandler):

    def do_GET(self):
        src_ip, src_port = self.client_address
        logEvent(src_ip, src_port, "GET", self.path, "")
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        self.wfile.write(FAKE_PAGE.encode())

    def do_POST(self):
        src_ip, src_port = self.client_address
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")
        logEvent(src_ip, src_port, "POST", self.path, body)
        self.send_response(200)
        self.send_header("Content-type", "text/html")
        self.end_headers()
        self.wfile.write(FAKE_PAGE.encode())

    def log_message(self, format, *args):
        pass


def run():
    server = HTTPServer(("0.0.0.0", PORT), HoneypotHandler)
    print(f"Honeypot running on port {PORT}")
    server.serve_forever()


if __name__ == "__main__":
    run()
