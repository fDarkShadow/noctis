#!/usr/bin/env python3
"""Invision Community store mock (CVE-2024-30163).

INVISION_MODE: vuln (4.7.15, the SLEEP in a filter name runs for product group 2), patched
(4.7.16, filter names are integers), slow (every reply takes the same 3 s), other (not Invision,
but runs the sleep).
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("INVISION_MODE", "patched")
PAGE = "<html><body class='ipsApp'><script>ips.setSetting('baseURL', '/');</script></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not self.path.startswith("/index.php?/store"):
            self._send(404, "Not found")
            return
        if MODE == "slow":
            time.sleep(3)
        self._send(200, "<html><title>Shop</title></html>" if MODE == "other" else PAGE)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = parse_qs(body)
        if MODE == "slow":
            time.sleep(3)
        for name in form:
            sleep = re.match(r"filter\[` ON 1 UNION SELECT SLEEP\((\d+)\) OR \?=\?#\]$", name)
            if sleep and MODE in ("vuln", "other") and form.get("cat") == ["2"]:
                time.sleep(min(int(sleep[1]), 10))
        self._send(200, PAGE)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
