#!/usr/bin/env python3
"""gf-multi-uploader mock for CVE-2026-5581.
Modes (GFMU_MODE): vuln (1.1.8), patched (1.1.9), other (not WordPress)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GFMU_MODE", "patched")
VERSIONS = {"vuln": "1.1.8", "noposts": "1.1.8", "noroute": "1.1.8", "patched": "1.1.9", "stale": "1.1.8", "release2": "1.4.13"}
TITLE = "Multi Uploader for Gravity Forms"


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
        if MODE in VERSIONS and self.path == "/wp-content/plugins/gf-multi-uploader/readme.txt":
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSIONS[MODE]), "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
