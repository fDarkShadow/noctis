#!/usr/bin/env python3
"""Mitel Enterprise Manager web interface detection mock (no CVE).

POST /LoginPage.do

MITELEM_MODE
  vuln     the login page (title + Mitel Networks)
  patched  404
  echo     every path returns the page (control must suppress it)
  partial  title without any Mitel marker
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("MITELEM_MODE", "patched")
PAGE = "<html><head><title>MiVoice Enterprise Manager 8.2</title></head><body>Copyright Mitel Networks Corporation</body></html>"
PARTIAL = "<html><head><title>Enterprise Manager</title></head><body>Welcome</body></html>"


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

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGE)
        if path == "/LoginPage.do":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")

    do_GET = do_POST


if __name__ == "__main__":
    serve(Handler, HTTPServer)
