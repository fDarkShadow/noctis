#!/usr/bin/env python3
"""NetScaler login mock — POST /login/do_login.

NSC_MODE:
  vuln     nsroot/nsroot and nsrecover/nsroot answer 302 + SESSID cookie to /menu/neo, other logins get 200 (login page)
  patched  default passwords changed (every login the scanner builds gets the login page)
  always   every login answers 302 + SESSID (must stay clean)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("NSC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _page(self, code, body, extra=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._page(200, "<html><title>Citrix Login</title></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(), keep_blank_values=True))
        if self.path != "/login/do_login":
            return self._page(404, "Not found")
        ok = MODE == "always" or (MODE == "vuln" and form.get("username") in ("nsroot", "nsrecover") and form.get("password") == "nsroot")
        if ok:
            self._page(302, "", [("Set-Cookie", "startupapp=neo; path=/"), ("Set-Cookie", "SESSID=abc123; path=/; HttpOnly"), ("Location", "/menu/neo")])
        else:
            self._page(200, "<html><title>Citrix Login</title>Invalid credentials</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
