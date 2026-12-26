#!/usr/bin/env python3
"""WordPress + Download Manager media request (CVE-2024-2098), replies as observed on 3.2.89 and 3.2.90.

DM_MODE: vuln (3.2.89) | patched (3.2.90) | inactive (readme 3.2.89 present, plugin off: home page) |
blocked (readme 3.2.89, media request refused with 403) | other (no plugin).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DM_MODE", "patched")
VERSION = "3.2.90" if MODE == "patched" else "3.2.89"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if MODE == "other":
            return self._send(404, "Not found")
        if parts.path == "/wp-content/plugins/download-manager/readme.txt":
            return self._send(200, "=== Download Manager ===\nStable tag: %s\n" % VERSION)
        if parts.path != "/" or "wpdmmediaid" not in query or MODE == "inactive":
            return self._send(200, "<html><body>Just a site</body></html>")
        if MODE == "blocked":
            return self._send(403, "Forbidden")
        # post 1 is missing on this site, so the probe has to go on to the next ID
        if query["wpdmmediaid"][0] == "1":
            return self._send(200, '<div class="w3eden">Media not found!</div>')
        if MODE == "vuln":
            return self._send(200, '<div class="w3eden">File not found!</div>')
        self._send(500, '<div class="wp-die-message">Invalid file path!</div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
