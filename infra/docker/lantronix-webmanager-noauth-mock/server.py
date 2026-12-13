#!/usr/bin/env python3
"""Lantronix web manager empty-password mock.

LTX_NOAUTH_MODE:
  vuln     /secure/ needs Basic auth, but any user with an empty password is accepted
  patched  /secure/ needs a real password (an empty one is refused)
  echo     honeypot: /secure/menu.htm is served to everyone (the 401 baseline must discard it)
"""
import base64
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LTX_NOAUTH_MODE", "patched")
MENU = ("<html><body><h1>Device Server Home Page</h1><a>Configure IP address and hostname</a> "
        "<a>Configure global server settings</a><input type=button value=\"Apply Settings\"> "
        "<input type=button value=\"Apply Defaults\"></body></html>")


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
            user, _, pw = base64.b64decode(a[6:]).decode().partition(":")
        except Exception:
            return False
        return MODE == "vuln" and pw == ""

    def do_GET(self):
        p = self.path.split("?")[0]
        if p in ("/secure/welcome.htm", "/secure/menu.htm"):
            if p == "/secure/menu.htm" and (MODE == "echo" or self._authed()):
                return self._send(200, MENU)
            if p == "/secure/welcome.htm" and self._authed():
                return self._send(200, "<html>Welcome</html>")
            return self._send(401, "Unauthorized", {"WWW-Authenticate": 'Basic realm="Lantronix"'})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
