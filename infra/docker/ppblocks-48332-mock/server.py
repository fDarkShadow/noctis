#!/usr/bin/env python3
"""Mock of a WordPress site using PublishPress Gutenberg Blocks (CVE-2025-48332). Modes: vuln (3.3.1), patched (3.3.2),
subdir (under /blog), other (another plugin's readme at the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PB48332_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "3.3.2" if MODE == "patched" else "3.3.1"
TITLE = "=== Some Other Plugin ===" if MODE == "other" else "=== Gutenberg Blocks - PublishPress Blocks Controls, Visibility, Reusable Blocks ==="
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
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/advanced-gutenberg/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
