#!/usr/bin/env python3
"""Dawa Pharma 1.0 login page for CVE-2023-53734.

MODE: vuln (the SLEEP in the e-mail field runs) | patched (no delay) | slow (every login is slow)."""
import os
import re
import time
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("DAWA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    PAGE = ('<html><head><title>Dawa Pharma Invoice System - Mayuri K</title></head><body>'
            '<form method="post"><input type="email" name="email"><input type="password" name="password">'
            '<button name="login">Sign in</button></form></body></html>')

    def do_GET(self):
        if self.path == "/pharmacy/login.php":
            return self._send(200, self.PAGE)
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/pharmacy/login.php":
            return self._send(404, "Not found")
        email = parse_qs(body).get("email", [""])[0]
        sleep = re.search(r"SLEEP\((\d+)\)", email)
        if MODE == "slow":
            time.sleep(6)
        elif MODE == "vuln" and sleep and "'" in email:
            time.sleep(min(int(sleep.group(1)), 8))
        return self._send(200, self.PAGE)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
