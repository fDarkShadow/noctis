#!/usr/bin/env python3
"""Monit web interface default-credentials mock.

MONIT_CREDS_MODE:
  vuln     Basic admin:monit opens the status page
  patched  every Basic login is refused (401)
  echo     honeypot: the status page is served to everyone, 401 never sent
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MONIT_CREDS_MODE", "patched")
PAGE = "<html><head><title>Monit: example</title></head><body>Monit Service Manager</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        a = self.headers.get("Authorization", "")
        if not a.startswith("Basic "):
            return False
        try:
            return base64.b64decode(a[6:]).decode() == "admin:monit"
        except Exception:
            return False

    def do_GET(self):
        if self.path == "/":
            if MODE == "echo" or (MODE == "vuln" and self._authed()):
                return self._send(200, PAGE)
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="monit"'})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
