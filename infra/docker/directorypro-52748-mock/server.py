#!/usr/bin/env python3
"""Mock of a WordPress site using Directory Pro (CVE-2025-52748). Modes: vuln (2.5.5), patched (9.0.0, hypothetical later release),
subdir (under /blog), other (another product's file at the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DP52748_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "9.0.0" if MODE == "patched" else "2.5.5"
CONTENT = ("=== Simple Business Directory Pro ===\nStable tag: " + VERSION + "\n" if MODE == "other" else "=== Directory Pro ===\nStable tag: " + VERSION + "\n")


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
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/directory-pro/readme.txt":
            self._send(200, CONTENT)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
