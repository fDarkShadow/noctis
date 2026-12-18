#!/usr/bin/env python3
"""SHARP printer web interface detected mock (no CVE).

GET /

SHARPPRN_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SHARPPRN_MODE", "patched")
PAGE = "<html><head><title>SHARP MX-3070N</title></head><body>SHARP</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, sharp=False):
        body = body.encode()
        self.send_response(code)
        if sharp:
            self.send_header("Extend-sharp-setting-status", "1")
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE, True)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, PAGE, True)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
