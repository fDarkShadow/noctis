#!/usr/bin/env python3
"""Mock of the wpDataTables readme.txt (CVE-2024-4895).

WPDT_MODE: vuln (3.4.2.12), subdir (same under /blog), patched (3.4.2.14), other (another plugin's readme).
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WPDT_MODE", "patched")
PATH = "/wp-content/plugins/wpdatatables/readme.txt"
if MODE == "subdir":
    PATH = "/blog" + PATH
VERSION = "3.4.2.14" if MODE == "patched" else "3.4.2.12"
NAME = "Table Press Lite" if MODE == "other" else "wpDataTables - WordPress Data Table, Dynamic Tables & Table Charts Plugin"
BODY = f"=== {NAME} ===\nStable tag: {VERSION}\n\n== Changelog ==\n= {VERSION} =\n* Fixes.\n\n= 3.4.2.11 =\n* Fixes.\n"
CT = "text/plain"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == PATH:
            return self._send(200, BODY, CT)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
