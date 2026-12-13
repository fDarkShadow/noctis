#!/usr/bin/env python3
"""PROLiNK PRN2001 router default-credentials mock.

PROLINK_DEF_MODE:
  vuln     Basic admin:password opens /
  patched  every Basic login is refused (401)
  acceptall honeypot: 401 realm PRN2001 without a login, the page for any Basic login
  otherrealm another device: realm "Other", admin:password opens the page
  echo     honeypot: the home page is served to everyone
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PROLINK_DEF_MODE", "patched")
PAGE = "<html><head><title>Home</title></head><body><h1>PROLiNK Wireless Router</h1><p class=t>>PROLiNK Wireless Router<</p></body></html>"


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
            if MODE == "acceptall":
                return True
            return base64.b64decode(a[6:]).decode() == "admin:password"
        except Exception:
            return False

    def do_GET(self):
        if self.path == "/":
            if MODE == "echo" or (MODE in ("vuln", "acceptall", "otherrealm") and self._authed()):
                return self._send(200, PAGE)
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="%s"' % ("Other" if MODE == "otherrealm" else "PRN2001")})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
