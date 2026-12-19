#!/usr/bin/env python3
"""WatchGuard Firebox web interface detection mock (no CVE).

GET /auth/login

WGF_MODE
  vuln     the page carries the markers
  patched  the page is not served (404)
  echo     every path returns the page (control must suppress it)
  partial  200 page without the markers (FP guard)
  root     the Fireware page is served on / only (/auth/login is 404)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("WGF_MODE", "patched")
PAGE = "<html><head><title>Login</title></head><body><div>Powered by WatchGuard Technologies</div></body></html>"

ROOT_PAGE = "<html><head><title>Fireware XTM User Authentication</title></head><body>login</body></html>"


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
        if MODE == "root" and path == "/":
            return self._send(200, ROOT_PAGE)
        if path == "/auth/login":
            if MODE == "vuln":
                return self._send(200, PAGE)
            if MODE == "partial":
                return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
