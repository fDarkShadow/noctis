#!/usr/bin/env python3
"""WordPress + Staging CDN mock (CVE-2025-23696).

SCDN_MODE: vuln or patched.
SCDN_VERSION: release announced by the plugin readme.txt.
SCDN_PRODUCT: name in the readme title (another product must stay clean).
SCDN_PREFIX: directory WordPress lives under (e.g. /blog).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SCDN_MODE", "patched")
VERSION = os.environ.get("SCDN_VERSION", "1.0" if MODE == "vuln" else "1.0.1")
PREFIX = os.environ.get("SCDN_PREFIX", "")
PRODUCT = os.environ.get("SCDN_PRODUCT", "Staging CDN")
README = f"=== {PRODUCT} ===\nContributors: noctis\nStable tag: {VERSION}\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX + "/wp-content/plugins/staging-cdn/readme.txt":
            self._send(200, README, "text/plain; charset=utf-8")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
