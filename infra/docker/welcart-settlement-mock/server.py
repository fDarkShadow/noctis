#!/usr/bin/env python3
"""WordPress mock for Welcart e-Commerce (CVE-2025-0511).

WEL_MODE: vuln (usc-e-shop 2.11.9) or patched (2.11.10).
WEL_VARIANT: other (another WordPress site that echoes the request and does not have the plugin).
WEL_PREFIX: serve WordPress under a subdirectory.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("WEL_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WEL_VARIANT", "")
PREFIX = os.environ.get("WEL_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if VARIANT == "other":
            return self._send(200, f"<html>You asked for {self.path}</html>", "text/html")
        if path == PREFIX + "/wp-content/plugins/usc-e-shop/readme.txt":
            version = "2.11.9" if VULN else "2.11.10"
            return self._send(200, f"=== Welcart e-Commerce ===\nStable tag: {version}\n")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
