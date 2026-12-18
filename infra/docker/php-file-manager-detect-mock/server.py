#!/usr/bin/env python3
"""PHP File Manager detection mock (no CVE).

GET /filemanager/index.php, /fm/index.php, /index.php

PHPFM_DET_MODE
  vuln     the admin login page on /filemanager/index.php
  root     the page on /index.php only
  patched  404 everywhere
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PHPFM_DET_MODE", "patched")
PAGE = (
    "<html><head><title>php File Manager - Admin Control Panel</title></head>"
    "<body><img src=\"gfx/logo_FileManager.gif\"></body></html>"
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
        if MODE == "vuln" and path == "/filemanager/index.php":
            return self._send(200, PAGE)
        if MODE == "root" and path == "/index.php":
            return self._send(200, PAGE)
        if MODE == "partial" and path.endswith("/index.php"):
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
