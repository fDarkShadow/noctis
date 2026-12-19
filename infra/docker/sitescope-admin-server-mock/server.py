#!/usr/bin/env python3
"""SiteScope web administration server mock (no CVE).

SITESCOPE_MODE
  vuln     401 with a BASIC challenge for the "SiteScope Administrator" realm
  patched  404
  echo     200 page that only mentions the realm text (no challenge)
  partial  401 BASIC challenge for another realm
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SITESCOPE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, realm=None):
        body = body.encode()
        self.send_response(code)
        if realm:
            self.send_header("WWW-Authenticate", 'BASIC realm="%s"' % realm)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "vuln":
            return self._send(401, "401 Unauthorized", "SiteScope Administrator")
        if MODE == "partial":
            return self._send(401, "401 Unauthorized", "Router Console")
        if MODE == "echo":
            return self._send(200, "<html>SiteScope Administrator</html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
