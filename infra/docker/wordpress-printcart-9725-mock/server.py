#!/usr/bin/env python3
"""Printcart product designer readme (CVE-2026-9725). MOCK_VARIANT=other serves another plugin."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN = os.environ.get("PRINTCART_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/wp-content/plugins/printcart-integration/readme.txt":
            name = "Some Other Designer" if VARIANT == "other" else "Printcart Store - Web to Print Product Designer"
            version = "2.5.2" if VULN else "2.5.3"
            self._send(200, f"=== {name} ===\nContributors: printcart\nStable tag: {version}\n", "text/plain")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
