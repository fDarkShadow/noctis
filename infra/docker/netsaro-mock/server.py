#!/usr/bin/env python3
# Mock for CVE-2011-3694 — NetSaro administration console page disclosure via NUL byte.
#
# NETSARO_MODE
#   vuln    : "/" carries the console title; /server-summary.nsp is refused (403) but
#             /server-summary.nsp%00 is served.
#   patched : /server-summary.nsp%00 is refused as well.
#   open    : a console that serves /server-summary.nsp to anybody (no bypass).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NETSARO_MODE", "patched")

PAGE = ("<html><head><title>NetSaro Administration Console</title></head><body>"
        "<h2>Server Summary</h2><h3>System Summary</h3><h3>Product Information</h3>"
        "<p>NetSaro Enterprise Messenger Server 2.0</p></body></html>")
ROOT = "<html><head><title>NetSaro Administration Console</title></head><body>Login</body></html>"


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

    def do_GET(self):
        # raw request target: http.server keeps %00 verbatim
        raw = self.path
        if raw == "/":
            self._send(200, ROOT)
        elif raw == "/server-summary.nsp":
            if MODE == "open":
                self._send(200, PAGE)
            else:
                self._send(403, "Forbidden")
        elif raw == "/server-summary.nsp%00" and MODE in ("vuln", "open"):
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
