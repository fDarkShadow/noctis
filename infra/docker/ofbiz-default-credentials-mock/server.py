#!/usr/bin/env python3
"""Apache OFBiz login mock. OFBIZ_MODE: vuln (admin/ofbiz logs in at /webtools/control/login), patched (password
changed), acceptall (every password shows the admin banner -> control suppresses), echo (no login handling)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("OFBIZ_MODE", "patched")
LOGIN_FORM = b'<html><body><form method="post" action="login">USERNAME PASSWORD</form></body></html>'
ADMIN_PAGE = b'<html><body><h1>Welcome THE ADMIN</h1><ul><li><a href="/webtools/control/logout">Logout</a></li></ul></body></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.endswith("/control/login"):
            return self._send(200, LOGIN_FORM)
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = parse_qs(self.rfile.read(n).decode("utf-8", "replace"))
        if self.path != "/webtools/control/login":
            return self._send(404, b"Not found")
        u = (data.get("USERNAME") or [""])[0]
        p = (data.get("PASSWORD") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and u == "admin" and p == "ofbiz"):
            return self._send(200, ADMIN_PAGE)
        self._send(200, LOGIN_FORM)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
