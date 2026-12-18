#!/usr/bin/env python3
"""Cradlepoint router login page mock (no CVE).

GET /login/

CPD_MODE
  vuln     login page with the Cradlepoint markers
  patched  404 everywhere
  echo     every path returns the page (control must suppress it)
  partial  200 login page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CPD_MODE", "patched")
PAGE = (
    '<html><head><script>manufacturer: "Cradlepoint Inc."; cplogin = window.cplogin || {}; cplogin.state = 1; '
    'cplogin.model = "AER2100"; cplogin.version = "6.5.1 build";</script></head><body>Login</body></html>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/login/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><body>Login</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
