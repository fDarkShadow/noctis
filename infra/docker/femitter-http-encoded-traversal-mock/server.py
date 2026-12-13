#!/usr/bin/env python3
"""Acritum Femitter HTTP encoded-path directory traversal mock.

FEMITTER_MODE:
  vuln     /%5C%5C..%2f..%2f..%2f..%2fwindows/win.ini%%20../ returns win.ini, anything else 404
  patched  every such request returns 404
  echo     honeypot: every request returns a win.ini-like page
The request path is read raw (not decoded) so the encoded sequences reach the check unchanged.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FEMITTER_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path
        if MODE == "echo":
            return self._send(200, WININI)
        if MODE == "vuln" and p.startswith("/%5C%5C..%2f..%2f..%2f..%2f") and p.endswith("windows/win.ini%%20../"):
            return self._send(200, WININI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
