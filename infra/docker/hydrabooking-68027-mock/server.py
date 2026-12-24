#!/usr/bin/env python3
"""Mock of a WordPress site using Hydra Booking (CVE-2025-68027). Modes: vuln (1.1.32), patched (1.1.33),
subdir (under /blog), other (another plugin's readme at the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HB68027_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "1.1.33" if MODE == "patched" else "1.1.32"
TITLE = "=== Some Other Plugin ===" if MODE == "other" else "=== Hydra Booking — Appointment Scheduling & Booking Calendar ==="
README = TITLE + "\nStable tag: " + VERSION + "\n\n== Description ==\nPlugin.\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/hydra-booking/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
