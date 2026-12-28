#!/usr/bin/env python3
"""WordPress + Blogger Image Import mock (CVE-2025-23689).

BII_MODE: vuln or patched.
BII_VERSION: release announced by the plugin readme.txt.
BII_PRODUCT: name in the readme title (another product must stay clean).
BII_PREFIX: directory WordPress lives under (e.g. /blog).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BII_MODE", "patched")
VERSION = os.environ.get("BII_VERSION", "2.1" if MODE == "vuln" else "2.0")
PREFIX = os.environ.get("BII_PREFIX", "")
PRODUCT = os.environ.get("BII_PRODUCT", "Blogger Image Import")
README = f"=== {PRODUCT} ===\nStable tag: trunk\n\n== Changelog ==\n\n= {VERSION} =\n* release\n\n= 1.2 =\n* older\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX + "/wp-content/plugins/blogger-image-import/readme.txt":
            self._send(200, README, "text/plain; charset=utf-8")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
