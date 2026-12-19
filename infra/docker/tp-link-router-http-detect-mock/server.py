#!/usr/bin/env python3
"""TP-Link wireless router web interface detection mock (no CVE).

GET /

TPLINKDET_MODE
  vuln     / answers 401 with a Basic realm "TP-LINK Wireless N Router WR841N"
  page     / answers 200 with the vendor link, "Router" and a modelName variable
  patched  nothing recognisable (404)
  echo     every path returns the 401 realm (control must suppress it)
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("TPLINKDET_MODE", "patched")
REALM = 'Basic realm="TP-LINK Wireless N Router WR841N"'
PAGE = ('<html><head><title>Router</title></head><body><a href="http://www.tp-link.com">TP-Link</a> Router'
        '<script>var modelName = "TL-WR841N";</script></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(401, "Unauthorized", {"WWW-Authenticate": REALM})
        if path == "/":
            if MODE == "vuln":
                return self._send(401, "Unauthorized", {"WWW-Authenticate": REALM})
            if MODE == "page":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
