#!/usr/bin/env python3
"""WHMCS detection mock (no CVE).

GET <dir>/index.php for dir in "", /whmcs

WHMCS_DETECT_MODE
  vuln     /index.php carries the whmcsBaseUrl marker
  subdir   only /whmcs/index.php carries the marker and sets no cookie
  cookie   only /whmcs/index.php sets a WHMCS<12 chars> session cookie, body without markers
  patched  nothing is served (404)
  echo     every path returns the marked page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WHMCS_DETECT_MODE", "patched")
PAGE = '<html><head><title>Client Area</title><script>var whmcsBaseUrl = "";</script></head><body>Portal</body></html>'
PLAIN = "<html><head><title>Client Area</title></head><body>Portal</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if MODE == "vuln" and path == "/index.php":
            return self._send(200, PAGE)
        if MODE == "subdir" and path == "/whmcs/index.php":
            return self._send(200, PAGE)
        if MODE == "cookie" and path == "/whmcs/index.php":
            return self._send(200, PLAIN, "WHMCSa1B2c3D4e5F6=abc; path=/; HttpOnly")
        if MODE == "partial" and path == "/index.php":
            return self._send(200, PLAIN, "PHPSESSID=abc")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
