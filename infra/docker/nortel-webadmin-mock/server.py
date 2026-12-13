#!/usr/bin/env python3
"""Nortel (Bay Networks) web management login mock (default account ro / ro).

GET / serves the login page with a hidden nonce. POST / takes encoded=<user>:<md5(user:password:nonce)>
and, on a good login, answers the frameset (logo.html) with Set-Cookie: auth=...; otherwise the login page.

NORTEL_MODE
  vuln       ro / ro logs in; any other credentials get the login page.
  patched    the password was changed: every login gets the login page.
  acceptall  a broken service that logs EVERYBODY in (the feed's random-password control suppresses it).
  echo       not this bug: every request answers 200 and reflects the request body.
"""
import hashlib
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("NORTEL_MODE", "patched")
NONCE = "9a8b7c6d5e4f3a2b"
LOGIN = ('<html><form method="post" action="/">\r\n'
         '<input type="hidden" name="nonce" value="%s">\r\n'
         '<input type="text" name="user"><input type="password" name="pass"></form></html>' % NONCE)
FRAMES = '<html><frameset><frame src="logo.html"><frame src="menu.html"></frameset></html>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "Nortel echo " + self.path)
        self._send(200 if self.path == "/" else 404, LOGIN if self.path == "/" else "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1")
        if MODE == "echo":
            return self._send(200, "Nortel echo " + raw)
        f = parse_qs(raw)
        enc = f.get("encoded", [""])[0]
        nonce = f.get("nonce", [""])[0]
        user, _, digest = enc.partition(":")
        good = (user == "ro" and nonce == NONCE
                and digest == hashlib.md5(("ro:ro:" + NONCE).encode()).hexdigest())
        if MODE == "acceptall" or (MODE == "vuln" and good):
            return self._send(200, FRAMES, [("Set-Cookie", "auth=0123456789abcdef; path=/")])
        self._send(200, LOGIN)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
