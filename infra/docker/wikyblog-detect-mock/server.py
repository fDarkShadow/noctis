#!/usr/bin/env python3
"""WikyBlog web interface detection mock (no CVE).

GET /index.php

WIKYDET_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  blog     page only under /blog/index.php
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WIKYDET_MODE", "patched")
PAGE = "<html><head><title>My Wiki</title></head><body><div id=\"c\">Hello</div><span>Powered by <a href=\"http://www.wikyblog.com\" target=\"_blank\">WikyBlog</a></span> <a href=\"/\">>WikyBlog<</a></body></html>"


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
        if MODE == "blog" and path == "/blog/index.php":
            return self._send(200, PAGE)
        if path == "/index.php":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
