#!/usr/bin/env python3
"""Billing Software loginCheck.php. Modes: vuln (SLEEP runs), patched (parameterised), slow (every login slow), tarpit (delay grows after
failed logins)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
import time
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("BILLING_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")


FAILS = [0]


class Billing(Handler):
    def do_GET(self):
        if self.path == "/":
            self._send(200, '<form action="loginCheck.php" method="post"><input name="username"><input name="password"></form>')
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        if self.path != "/loginCheck.php":
            self._send(404, "Not Found")
            return
        user = parse_qs(self._body()).get("username", [""])[0]
        m = re.search(r"' OR \(SELECT 1 FROM \(SELECT SLEEP\((\d)\)\)x\)=2-- -$", user)
        FAILS[0] += 1
        if MODE == "tarpit" and FAILS[0] > 1:
            time.sleep(4)
        if MODE == "slow":
            time.sleep(4)
        elif MODE == "vuln" and m:
            time.sleep(int(m.group(1)))
        self._send(200, "Invalid username or password")


if __name__ == "__main__":
    serve(Billing, HTTPServer)
