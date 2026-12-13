#!/usr/bin/env python3
"""Mongoose mock — overlong-encoded traversal (%c0%2e...) to windows/win.ini.

MGT_MODE:
  vuln     /%c0%2e%c0%2e<sep>...windows<sep>win.ini returns win.ini content, other files a 404
  patched  every traversal request returns 404
  always   every request returns win.ini content (honeypot, must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MGT_MODE", "patched")
WININI = b"; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if MODE == "always":
            return self._send(200, WININI)
        if MODE == "vuln" and p.startswith("/%c0%2e%c0%2e") and p.endswith("win.ini"):
            return self._send(200, WININI)
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
