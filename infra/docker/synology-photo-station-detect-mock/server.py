#!/usr/bin/env python3
"""Synology Photo Station detection mock (no CVE).

GET /photo/

SYNO_PHOTO_DETECT_MODE
  vuln     login page titled "Photo Station 6" with webapi/auth.php
  meta     no title match, "Synology Photo Station 5" meta content with webapi/auth.php
  patched  404
  echo     every path returns the page (control must suppress it)
  partial  title match without the webapi/auth.php reference (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("SYNO_PHOTO_DETECT_MODE", "patched")
PAGE = '<html><head><title>Photo Station 6</title></head><body><script src="webapi/auth.php?v=6.8-3411"></script></body></html>'
META = '<html><head><title>Login</title><meta name="description" content="Synology Photo Station 5"></head><body><script src="webapi/auth.php"></script></body></html>'
PARTIAL = '<html><head><title>Photo Station 6</title></head><body>Welcome</body></html>'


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
        if path == "/photo/":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "meta":
                return self._send(200, META)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
