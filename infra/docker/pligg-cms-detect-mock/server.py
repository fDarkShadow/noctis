#!/usr/bin/env python3
"""Pligg CMS detected mock (no CVE).

GET /index.php, /pligg/index.php, /cms/index.php

PLGDET_MODE
  vuln     ['/pligg/index.php'] carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PLGDET_MODE", "patched")
PAGE = "<html><body><div id=\"footer\">Copyright &copy; 2010 Pligg <a href=\"http://www.pligg.com\">Content Management System</a></div></body></html>"
SERVED = ["/pligg/index.php"]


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
        if path in SERVED:
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
