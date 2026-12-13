#!/usr/bin/env python3
"""minaliC web server encoded-path directory traversal mock.

MINALIC_MODE:
  vuln     seven "..%2f" (or "..%5c") sequences + windows/win.ini return win.ini, anything else 404
  patched  every such request returns 404
  echo     honeypot: every request returns a win.ini-like page
The Server header names minaliC in every mode. The request path is read raw (not decoded).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MINALIC_MODE", "patched")
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
TRAV = re.compile(r"^/?(\.\.%2f|\.\.%5c){7}windows/win\.ini$", re.I)


class Handler(BaseHTTPRequestHandler):
    server_version = "minaliC"
    sys_version = ""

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
        if MODE == "echo":
            return self._send(200, WININI)
        if MODE == "vuln" and TRAV.match(self.path):
            return self._send(200, WININI)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
