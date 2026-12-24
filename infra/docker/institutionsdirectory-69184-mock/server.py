#!/usr/bin/env python3
"""Mock of a WordPress site using Institutions Directory (CVE-2025-69184). Modes: vuln (1.3.4), patched (9.0.0, hypothetical fixed release),
subdir (under /blog), other (another plugin's readme at the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ID69184_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "9.0.0" if MODE == "patched" else "1.3.4"
TITLE = "=== Some Other Plugin ===" if MODE == "other" else "=== Institutions Directory ==="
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
        if urlsplit(self.path).path == PREFIX + "/wp-content/plugins/institutions-directory/readme.txt":
            self._send(200, README)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
