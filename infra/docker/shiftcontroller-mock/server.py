#!/usr/bin/env python3
"""ShiftController (WordPress plugin) mock for CVE-2024-9435.

GET  <SC_PREFIX>/wp-content/plugins/shiftcontroller/readme.txt  -> SC_README
POST <SC_PREFIX>/ with a field name starting "hc-" that holds a forbidden character is rejected
with the field name echoed back: raw in vuln mode, HTML-escaped in patched mode (4.9.67+).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN = os.environ.get("SHIFTCONTROLLER_MODE", "patched") == "vuln"
PREFIX = os.environ.get("SC_PREFIX", "")
README = os.environ.get("SC_README", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PREFIX + "/wp-content/plugins/shiftcontroller/readme.txt":
            self._send(200, README, "text/plain")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if urlsplit(self.path).path != PREFIX + "/":
            return self._send(404, "Not found", "text/plain")
        for key, _ in parse_qsl(body, keep_blank_values=True):
            if key.startswith("hc-") and not re.fullmatch(r"[A-Za-z0-9:_/\-~]+", key):
                shown = key if VULN else html.escape(key)
                return self._send(200, f'Disallowed Key Characters on: "{shown}"<br>')
        self._send(200, "<html><body>Home</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
