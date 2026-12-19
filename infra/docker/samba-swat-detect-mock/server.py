#!/usr/bin/env python3
"""Samba Web Administration Tool (SWAT) detection mock (no CVE).

GET /

SWAT_MODE
  vuln     the product page is served on /
  patched  the page is not served (404)
  echo     every path returns the page (the control request must suppress it)
  partial  200 generic page without the product markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SWAT_MODE", "patched")
PAGE = "<html><body>401 Authorization Required</body></html>"
HEADERS = {"WWW-Authenticate": "Basic realm=\"SWAT\""}
CODE = 401


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo" or (MODE == "vuln" and path == "/"):
            return self._send(CODE, PAGE, HEADERS)
        if MODE == "partial" and path == "/":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
