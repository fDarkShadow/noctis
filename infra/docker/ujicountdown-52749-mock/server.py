#!/usr/bin/env python3
"""Mock of a WordPress site using Uji Countdown (CVE-2025-52749). Modes: vuln (3.0), patched (9.0.0, hypothetical later release),
subdir (under /blog), other (another product's file at the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("UJ52749_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "9.0.0" if MODE == "patched" else "3.0"
CONTENT = ("=== Some Other Plugin ===\nStable tag: " + VERSION + "\n" if MODE == "other" else "=== Uji Countdown ===\nStable tag: " + VERSION + "\n")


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
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/uji-countdown/readme.txt":
            self._send(200, CONTENT)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
