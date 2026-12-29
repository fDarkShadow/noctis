#!/usr/bin/env python3
"""Quick.Cart public pages (CVE-2025-67683). Modes: vuln, patched, other."""
import os
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("QUICKCART_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path not in ("/", "/admin.php"):
            self._send(404, "Not found")
            return
        version = {"vuln": "6.7", "patched": "6.8"}.get(MODE)
        if version:
            self._send(200, f'<html><head><meta name="generator" content="Quick.Cart v{version}" /></head><body></body></html>')
        else:
            self._send(200, "<html><body>Advisory: Quick.Cart v6.7 reflected XSS, upgrade now.</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
