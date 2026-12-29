#!/usr/bin/env python3
"""Mock of the AHAthat Plugin readme.txt (CVE-2024-12595).

AHA_MODE: vuln (1.6, Stable tag 4.3 like the real package), subdir (same under /blog), patched (hypothetical 1.7),
other (another plugin's readme).
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AHA_MODE", "patched")
PATH = "/wp-content/plugins/ahathat/readme.txt"
if MODE == "subdir":
    PATH = "/blog" + PATH
VERSIONS = ["1.6", "1.5", "1.0"]
if MODE == "patched":
    VERSIONS.insert(0, "1.7")
NAME = "Some Other Plugin" if MODE == "other" else "AHAthat Plugin"
BODY = f"=== {NAME} ===\nStable tag: 4.3\n\n== Changelog ==\n" + "".join(f"= {v} =\n* Changes.\n\n" for v in VERSIONS)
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
