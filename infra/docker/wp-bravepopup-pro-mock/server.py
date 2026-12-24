#!/usr/bin/env python3
"""Brave Conversion Engine PRO readme.txt. MOCK_MODE=other serves another plugin."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse
from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")

    def do_GET(self):
        if self.path == "/wp-content/plugins/bravepopup-pro/readme.txt":
            name = "Some Other Plugin" if MODE == "other" else "Brave Conversion Engine PRO"
            v = "0.7.7" if MODE in ("vuln", "other") else "0.7.8"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, v), "text/plain")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
