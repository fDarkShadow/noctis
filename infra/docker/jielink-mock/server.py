#!/usr/bin/env python3
"""JieLink+ GetParkController (CVE-2023-54424). No database: the XPath error is built.

JIELINK_MODE: vuln, patched (the value is treated as text), echo (error page quoting the request).
"""
import os
import hashlib
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("JIELINK_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        if self.path != "/mobile/Remote/GetParkController":
            return self._send(404, "Not found")
        value = form.get("deviceId", [""])[0]
        found = re.search(r"md5\((\d+)\)", value)
        if MODE == "vuln" and found:
            error = ("~" + hashlib.md5(found[1].encode()).hexdigest())[:32]
            return self._send(500, f"XPATH syntax error: '{error}'")
        if MODE == "echo":
            return self._send(500, f"XPATH syntax error near {value}")
        self._send(200, '{"data": []}', "application/json")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
