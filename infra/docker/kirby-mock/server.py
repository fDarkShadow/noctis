#!/usr/bin/env python3
"""Mock of the Kirby Panel login page (CVE-2024-26481).

KIRBY_MODE: vuln (4.1.0), vuln3 (3.9.8), patched (4.1.1), other (another application using the same folder layout).
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("KIRBY_MODE", "patched")
PATH = "/panel"
VERSION = {"vuln": "4.1.0", "vuln3": "3.9.8", "patched": "4.1.1", "other": "4.1.0"}[MODE]
TITLE = "Admin" if MODE == "other" else "Kirby Panel"
HASH = hashlib.md5(VERSION.encode()).hexdigest()
BODY = (f'<!DOCTYPE html><html><head><title>{TITLE}</title>'
        f'<link rel="stylesheet" href="http://localhost/media/panel/{HASH}/css/style.min.css"></head>'
        '<body><div id="app"></div></body></html>')
CT = "text/html; charset=UTF-8"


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
