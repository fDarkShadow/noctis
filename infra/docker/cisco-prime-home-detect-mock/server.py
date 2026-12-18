#!/usr/bin/env python3
"""Cisco Prime Home web interface detection mock (no CVE).

CPHD_MODE:
  vuln     /: Cisco Prime Home login page with a version
  guest    only /web/guest answers (fallback path), with the powered-by marker
  patched  404 everywhere
  echo     every path returns the login page (control must suppress it)
  partial  / answers 200 without the markers
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CPHD_MODE", "patched")
LOGIN = ('<html><head><title>Cisco Prime Home Login</title></head>'
         '<body><div class="acsVersion">6.5.0.1</div></body></html>')
GUEST = ('<html><head><title>Welcome</title></head>'
         '<body><div class="powered-by"> Cisco Prime Home</div></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, LOGIN)
        if path == "/":
            if MODE == "vuln":
                return self._send(200, LOGIN)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        if path == "/web/guest" and MODE == "guest":
            return self._send(200, GUEST)
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
