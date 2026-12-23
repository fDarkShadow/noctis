#!/usr/bin/env python3
"""Infoticketing discount code (CVE-2025-41002). vuln: SLEEP(n) in the quoted code is executed.

IT_SLOW=1: every quoted code is slow (a filter or a loaded server), whatever the requested wait.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("IT_MODE", "patched") == "vuln"
SLOW = os.environ.get("IT_SLOW", "") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if self.path != "/components/cart/cartApplyDiscount.php":
            return self._send(404, "{}")
        code = form.get("code", [""])[0]
        wait = re.search(r"' AND .*SLEEP\((\d)\)", code)
        if SLOW and "'" in code:
            time.sleep(7)
        elif VULN and wait:
            time.sleep(int(wait.group(1)))
        self._send(200, '{"success":false}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
