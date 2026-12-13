#!/usr/bin/env python3
"""Cleartext credentials login mock (no CVE).

CLRL_MODE
  vuln     /login serves an HTML form with a password field, /admin answers 401 Basic
  basic    only /admin answers 401 with a Basic challenge
  patched  /login redirects to HTTPS, /admin gives 403, no password field anywhere
  digest   /admin answers 401 with a Digest challenge, no password field (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("CLRL_MODE", "patched")
FORM = '<html><body><form method="post"><input name="user"><input type="password" name="pw"></form></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/login" and MODE == "vuln":
            return self._send(200, FORM)
        if path == "/admin":
            if MODE in ("vuln", "basic"):
                return self._send(401, "Authentication required", extra={"WWW-Authenticate": 'Basic realm="noctis"'})
            if MODE == "digest":
                return self._send(401, "Authentication required", extra={"WWW-Authenticate": 'Digest realm="noctis", nonce="x"'})
            return self._send(403, "Forbidden")
        if path == "/login" and MODE == "patched":
            return self._send(301, "", extra={"Location": "https://example.invalid/login"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
