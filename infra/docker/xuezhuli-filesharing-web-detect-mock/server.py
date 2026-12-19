#!/usr/bin/env python3
"""XuezhuLi FileSharing web interface detection mock (no CVE).

GET /index.php

XFS_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  sub      the page is served under /FileSharing/index.php only
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("XFS_MODE", "patched")
PAGE = "<html><head><title>File Manager</title></head><body>Username <a href=\"x\">login</a> <a href=\"y\">signup</a></body></html>"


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
        if MODE == "sub" and path == "/FileSharing/index.php":
            return self._send(200, PAGE)
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/index.php":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
