#!/usr/bin/env python3
"""PHP Utility Belt web interface detected mock (no CVE).

GET <dir>/index.php

PUB_MODE
  vuln     the page under /pubn carries the markers
  root     the page at the web root
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("PUB_MODE", "patched")
PAGE = "<html><head><title>PHP Utility Belt</title></head><body><textarea>// PHP goes here</textarea></body></html>"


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
        if path == "/pubn/index.php" and MODE == "vuln":
            return self._send(200, PAGE)
        if path == "/index.php":
            if MODE == "root":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
