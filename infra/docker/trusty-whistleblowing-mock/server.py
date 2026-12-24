#!/usr/bin/env python3
"""Trusty Whistleblowing <= 2.0.1 missing authorization (CVE-2025-52818). MOCK_MODE=vuln|patched, MOCK_OTHER=1: another plugin's readme."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/plain; charset=utf-8", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/wp-content/plugins/trusty-whistleblowing-solution/readme.txt":
            if OTHER:
                return self._send(200, "=== Other Forms ===\nStable tag: 1.0.0\n")
            return self._send(200, "=== Trusty Whistleblowing Solution ===\nStable tag: %s\n" % ("2.0.0" if VULN else "2.0.1"))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
