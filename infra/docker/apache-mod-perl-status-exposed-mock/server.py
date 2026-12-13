#!/usr/bin/env python3
"""Apache HTTP Server mod_perl /perl-status accessible mock.

PERLSTATUS_MODE:
  vuln     /perl-status returns the page, other paths 404
  patched  /perl-status is denied (403)
  echo     honeypot: every path returns the page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PERLSTATUS_MODE", "patched")
BODY = '<html><head><title>Apache2::Status</title></head><body>Embedded Perl version <b>v5.34.0</b> for <b>Apache/2.4.52 (Ubuntu) mod_perl/2.0.12</b> process 1</body></html>'.encode()
PATH = '/perl-status'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "echo":
            return self._send(200, BODY, 'text/html')
        if path == PATH:
            if MODE == "vuln":
                return self._send(200, BODY, 'text/html')
            return self._send(403, b"Forbidden")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
