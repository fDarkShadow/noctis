#!/usr/bin/env python3
"""Mock of a WordPress site using Emu2 Email Users 2 (CVE-2025-52750). Modes: vuln (0.83b), patched (0.90, hypothetical later release),
subdir (under /blog), other (another product's file at the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("E52750_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "0.90" if MODE == "patched" else "0.83b"
CONTENT = ("=== Email Users ===\rStable tag: " + VERSION + "\r" if MODE == "other" else "=== Emu2 - Email Users 2 ===\rContributors: 1manfactory\rStable tag: " + VERSION + "\r")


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
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/emu2-email-users-2/readme.txt":
            self._send(200, CONTENT)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
