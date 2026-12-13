#!/usr/bin/env python3
"""Grandstream web UI login mock (/cgi-bin/login + /cgi-bin/dologin).

GRANDSTREAM_MODE
  vuln       admin / admin (with the session token) and the end-user password 123 open the settings page.
  patched    the passwords were changed: every login answers the login form again.
  acceptall  a broken service that opens the settings page for ANY password (control suppresses it).
  echo       not this bug: every path answers 200 with a reflector page that names the product.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("GRANDSTREAM_MODE", "patched")
TOKEN = "a1b2c3d4e5f6"
LOGIN = ('<html><form action="/cgi-bin/dologin" method="post">'
         '<input name="session_token" type=hidden value="%s">'
         '<input name="username"><input name="P2" type=password></form></html>' % TOKEN)
SETTINGS = "<html><b>Software Version: </b>1.0.4.11<br><b>BASIC SETTINGS</b><b>ADVANCED SETTINGS</b></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<html>Grandstream echo %s</html>" % self.path)
        if self.path == "/cgi-bin/login":
            return self._send(200, LOGIN)
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "echo":
            return self._send(200, "<html>Grandstream echo %s</html>" % raw)
        if self.path != "/cgi-bin/dologin":
            return self._send(404, "Not found")
        f = parse_qs(raw)
        pw = f.get("P2", [""])[0]
        user = f.get("username", [""])[0]
        tok = f.get("session_token", [""])[0]
        ok = MODE == "acceptall" or (MODE == "vuln" and (
            (user == "admin" and pw == "admin" and tok == TOKEN) or (not user and pw == "123")))
        self._send(200, SETTINGS if ok else LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
