#!/usr/bin/env python3
"""Mock of a WordPress site using the Themebox theme (CVE-2025-52747). Modes: vuln (1.4.2), patched (9.0.0, hypothetical later release),
subdir (under /blog), other (another product's file at the same path)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("T52747_MODE", "patched")
PREFIX = "/blog" if MODE == "subdir" else ""
VERSION = "9.0.0" if MODE == "patched" else "1.4.2"
CONTENT = ("/*\nTheme Name: Other Theme\nAuthor: Someone\nVersion: " + VERSION + "\n*/\n" if MODE == "other" else "/*\nTheme Name: Themebox - Digital Products Ecommerce\nAuthor: Jthemes\nVersion: " + VERSION + "\nText Domain: themebox\n*/\n")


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
        if urlsplit(self.path).path == PREFIX + "/wp-content/themes/themebox/style.css":
            self._send(200, CONTENT)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
