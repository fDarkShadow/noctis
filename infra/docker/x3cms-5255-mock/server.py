#!/usr/bin/env python3
"""X3 CMS admin login username XSS mock (CVE-2011-5255).

X3_MODE:
  vuln     POST <dir>/admin/login.php prints the username raw inside an inline script
  patched  the username is HTML-encoded
  echo     catch-all: every POST (any path) prints the username raw; the login page is served at <dir>/admin/login.php
X3_DIR: install folder, default "" (web root); other paths answer 404 (echo answers POST everywhere).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("X3_MODE", "patched")
DIR = os.environ.get("X3_DIR", "").rstrip("/")
LOGIN = DIR + "/admin/login.php"
TOKEN = "0a1b2c3d4e5f60718293a4b5c6d7e8f9"

PAGE = ('<html><head><title>User login | X3CMS</title></head><body><h1>X3 CMS</h1>'
        '<form method="post" action="%s"><input type="hidden" name="x4token" value="%s" />'
        '<input name="username" /><input name="password" type="password" /></form>%s</body></html>')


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
        if self.path.split("?")[0] == LOGIN:
            self._send(200, PAGE % (LOGIN, TOKEN, ""))
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"))
        if MODE != "echo" and self.path.split("?")[0] != LOGIN:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        user = form.get("username", [""])[0]
        if MODE == "patched":
            user = html.escape(user)
        self._send(200, PAGE % (LOGIN, TOKEN, "<script>var u = '%s';</script>" % user))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
