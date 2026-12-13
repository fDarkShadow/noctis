#!/usr/bin/env python3
"""Aastra OpenCom 1000 mock — /login.html challenge, POST /summary.html login, /top-bar.html?uid= session page.

AOC_MODE:
  vuln     Admin/Admin accepted: 302 to /main.html?uid=<id>, the top bar then offers javascript:FunctionLogout()
  patched  default password changed (every login the scanner sends is refused with a 200 login page)
  always   every login POST answers 302 with a uid (the wrong-password control is redirected too, must stay clean)
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("AOC_MODE", "patched")
TOKEN = "a1b2c3d4e5f60718"
UID = "7f3a9c21"


def md5(s):
    return hashlib.md5(s.encode()).hexdigest()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/login.html":
            return self._send(200, "<html><form><INPUT TYPE=hidden NAME='login' VALUE='%s'></form></html>" % TOKEN)
        if u.path == "/top-bar.html":
            if parse_qs(u.query).get("uid") == [UID]:
                return self._send(200, "<html><a href=\"javascript:FunctionLogout()\">Logout</a></html>")
            return self._send(200, "<html>login</html>")
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        q = parse_qs(self.rfile.read(n).decode())
        if self.path != "/summary.html":
            return self._send(404, "Not found")
        good = q.get("user") == ["Admin"] and q.get("login") == [md5(TOKEN + md5("Admin"))]
        if MODE == "always" or (MODE == "vuln" and good):
            return self._send(302, "", {"Location": "/main.html?uid=" + UID})
        self._send(200, "<html>login failed</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
