#!/usr/bin/env python3
"""Mock of a WordPress site using GravityWP - Merge Tags (CVE-2025-49271). Modes: vuln (1.4.4), patched (1.4.5),
subdir (under /blog), other (another plugin's readme at the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("GM49271_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "1.4.5" if MODE == "patched" else "1.4.4"
TITLE = "=== Some Other Plugin ===" if MODE == "other" else "=== GravityWP - Merge Tags ==="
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
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/gravitywp-merge-tags/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
