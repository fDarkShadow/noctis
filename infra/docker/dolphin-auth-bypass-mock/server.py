#!/usr/bin/env python3
"""Dolphin administration/profiles.php authentication bypass mock.

DAB_MODE
  vuln     the cookie memberID=1 with an array memberPassword[] opens the admin panel without a password check
  patched  the admin panel always asks for a login
  always   the admin panel is shown to every request (the control must keep it clean)
DAB_DIR (default "") is the directory Dolphin is served under.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("DAB_MODE", "patched")
DIR = os.environ.get("DAB_DIR", "").rstrip("/")
ADMIN = "<html><body><h1>Admin Menu</h1><a title=\"Logout\" href=\"logout.php\">x</a></body></html>"
LOGIN = "<html><body><form>Login to the administration panel</form></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/administration/profiles.php":
            return self._send(404, "Not found")
        cookie = self.headers.get("Cookie") or ""
        if MODE == "always" or (MODE == "vuln" and "memberID=1" in cookie and "memberPassword[]=" in cookie):
            return self._send(200, ADMIN)
        self._send(200, LOGIN)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
