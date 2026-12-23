#!/usr/bin/env python3
"""easy-post-submission mock for CVE-2026-4431.
Modes (EPS_MODE): vuln (2.3.0), patched (2.4.0), other (not WordPress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("EPS_MODE", "patched")
VERSIONS = {"vuln": "2.3.0", "noposts": "2.3.0", "noroute": "2.3.0", "patched": "2.4.0", "stale": "2.3.0", "release2": "1.4.13"}
TITLE = "Easy Post Submission - Frontend Posting, Guest Publishing & Submit Content for WordPress"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE in VERSIONS and self.path == "/wp-content/plugins/easy-post-submission/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSIONS[MODE]), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
