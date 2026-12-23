#!/usr/bin/env python3
"""Mock for CVE-2026-90888.
Modes (LEADSNAP_MODE): vuln (1.25), patched (1.26), other (not WordPress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LEADSNAP_MODE", "patched")
VERSIONS = {"vuln": "1.25", "patched": "1.26"}
TITLE = "LeadSnap"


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
        if MODE in VERSIONS and self.path == "/wp-content/plugins/leadsnap/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSIONS[MODE]), "text/plain")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
