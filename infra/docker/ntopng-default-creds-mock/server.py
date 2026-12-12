#!/usr/bin/env python3
"""ntopng default admin credentials mock.

NTOPNG_CREDS_MODE:
  vuln     admin / admin gets a session cookie that shows the admin menu on /
  patched  every login is refused (no cookie)
  echo     honeypot: every login gets a cookie and / shows the admin menu to everyone
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("NTOPNG_CREDS_MODE", "patched")
PAGE = ("<html><body><ul><li><a href=\"/lua/logout.lua\"><i class=\"fa fa-sign-out\"></i> Logout admin</a></li></ul>"
        "<a href=\"/lua/admin/users.lua\"><span class=\"label label-primary\">admin</span></a></body></html>")
SESSION = "0a1b2c3d4e5f"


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

    def do_GET(self):
        if self.path == "/":
            if MODE == "echo" or (MODE == "vuln" and "session=" + SESSION in self.headers.get("Cookie", "")):
                return self._send(200, PAGE)
            return self._send(200, "<html><body>Please log in</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        if self.path == "/authorize.html":
            ok = form.get("user", [""])[0] == "admin" and form.get("password", [""])[0] == "admin"
            if MODE == "echo" or (MODE == "vuln" and ok):
                return self._send(302, "", {"Set-Cookie": "session=" + SESSION + "; path=/", "Location": "/"})
            return self._send(302, "", {"Location": "/lua/login.lua?error=1"})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
