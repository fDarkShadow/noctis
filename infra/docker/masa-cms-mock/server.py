#!/usr/bin/env python3
"""Masa CMS mock — CVE-2026-40330 version test. MASA_MODE: vuln (7.5.2) |
patched (7.5.3) | other (a different CMS)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MASA_MODE", "patched")
VERSION = os.environ.get("MASA_VERSION", "7.5.2" if MODE == "vuln" else "7.5.3")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        body = b"<html><head><title>Home</title></head><body>Welcome</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        generator = "WordPress 7.5.2" if MODE == "other" else f"Masa CMS {VERSION}"
        self.send_header("Generator", generator)
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
