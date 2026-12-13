#!/usr/bin/env python3
"""HP LaserJet information pages mock (no CVE).

GET /info_specialPages.html?tab=Home&menu=InfoPages

HPLJINFO_MODE
  vuln     the page lists "Print Information Pages" and a set_config_password.html link
  patched  the page asks for the administrator login (401)
  echo     honeypot: every path returns the information pages page
  partial  heading without the password setup link (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("HPLJINFO_MODE", "patched")
PAGE = (
    '<html><body><div class="hd">>Print Information Pages<</div>'
    '<a href="set_config_password.html">Password</a></body></html>'
)
PARTIAL = '<html><body><div class="hd">>Print Information Pages<</div></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path != "/info_specialPages.html":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, PAGE)
        if MODE == "partial":
            return self._send(200, PARTIAL)
        self._send(401, "Authentication required")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
