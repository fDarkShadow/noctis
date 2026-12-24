#!/usr/bin/env python3
"""Titan Gym password change mock (CVE-2025-67147). TG_MODE: vuln (runs the injected delay), patched (bound
parameters, no delay), other (another application), slow (every POST is slow, whatever it asks)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("TG_MODE", "patched")
FORM = ('<title>%s | Login</title><form action="change_s_pwd.php" method="POST">'
        '<input name="login_id"><input type="text" name="login_key"></form>')
DONE = "<html><head><script>alert('Change Unsuccessful');</script></head></html>"
SLEEP = re.compile(r"^x' OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)t\)='9$")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/forgot_password.php":
            return self._send(200, FORM % ("Other Gym" if MODE == "other" else "Titan Gym"))
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        key = parse_qs(self.rfile.read(length).decode()).get("login_key", [""])[0]
        if self.path != "/change_s_pwd.php":
            return self._send(404, "Not found")
        found = SLEEP.match(key)
        if MODE == "slow":
            time.sleep(6)
        elif MODE == "vuln" and found:
            time.sleep(int(found.group(1)))
        self._send(200, DONE)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
