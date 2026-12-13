#!/usr/bin/env python3
"""Arecont Vision NVR default-credentials mock.

ARECONT_NVR_MODE:
  vuln     POST /auth.cgi with Basic admin/admin, admin/1234 or empty credentials answers "OK" (200), others 401
  patched  every login is refused (401)
  echo     honeypot: every login answers "OK"
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ARECONT_NVR_MODE", "patched")
DEFAULTS = {"admin:admin", "admin:1234", ":"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cred(self):
        a = self.headers.get("Authorization", "")
        if not a.startswith("Basic "):
            return None
        try:
            return base64.b64decode(a[6:]).decode()
        except Exception:
            return None

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n:
            self.rfile.read(n)
        if self.path == "/auth.cgi":
            if MODE == "echo" or (MODE == "vuln" and self._cred() in DEFAULTS):
                return self._send(200, "OK")
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="NVR"'})
        self._send(404, "Not found")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
