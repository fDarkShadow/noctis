#!/usr/bin/env python3
"""Brickcom network camera web interface detection mock (no CVE).

GET /

BRICK_MODE
  vuln     401 with a Basic realm starting brickcom
  patched  the page is not served (404)
  echo     every path returns 200 with the realm header (a 200 is not a challenge)
  partial  401 with another realm (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("BRICK_MODE", "patched")
PAGE = "<html><body>Unauthorized</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, realm="Brickcom IPCam"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if code == 401 or MODE == "echo":
            self.send_header("WWW-Authenticate", 'Basic realm="%s"' % realm)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/":
            if MODE == "vuln":
                return self._send(401, PAGE)
            if MODE == "partial":
                return self._send(401, "<html></html>", realm="router")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
