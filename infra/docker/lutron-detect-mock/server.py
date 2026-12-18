#!/usr/bin/env python3
"""Lutron device web interface mock (no CVE).

LUTRONDET_MODE
  vuln     200 LUTRON login page on /
  patched  404 everywhere
  echo     the login page on every path (control must suppress it)
  partial  200 page with the heading but no password field (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LUTRONDET_MODE", "patched")
PAGE = (
    "<html><body><h1>LUTRON</h1><form><input name=\"login\" type=\"text\">"
    "<input name=\"password\" type=\"password\"></form></body></html>"
)
PARTIAL = '<html><body><h1>LUTRON</h1><form><input name="login" type="text"></form></body></html>'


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
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
