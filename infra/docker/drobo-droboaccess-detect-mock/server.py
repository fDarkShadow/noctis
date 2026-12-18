#!/usr/bin/env python3
"""Drobo DroboAccess web interface detection mock (no CVE).

GET /index.php/login and /DroboAccess/

DRAD_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  app      only the DroboApp page /DroboAccess/ is served
  partial  200 page without the markers (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DRAD_MODE", "patched")
PAGE2 = "<html><head><title>DroboAccess DroboApp</title></head><body>Password strength</body></html>"
PAGE = "<html><head><title>Drobo Access</title></head><body><label class=\"infield\">Password</label></body></html>"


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
        if MODE == "app":
            if path == "/DroboAccess/":
                return self._send(200, PAGE2)
            return self._send(404, "Not found")
        if path in ("/index.php/login", "/DroboAccess/"):
            if MODE == "vuln":
                return self._send(200, PAGE if path == "/index.php/login" else PAGE2)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
