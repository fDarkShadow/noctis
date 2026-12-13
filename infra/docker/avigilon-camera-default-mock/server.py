#!/usr/bin/env python3
"""Avigilon camera web application default-credentials mock (Wicket login form).

A successful login keeps the visitor's session (the reply carries the same JSESSIONID); a rejected one
re-renders the form without it.

AVIGILON_MODE:
  vuln      supervisor / supervisor keeps the session
  patched   every login is rejected
  anylogin  honeypot: every login keeps the session (the random-credential control must discard it)
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AVIGILON_MODE", "patched")
FORM = "<html><body><form><input name=\"userName\"><input name=\"password\" type=\"password\"></form></body></html>"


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
        if urlsplit(self.path).path == "/":
            return self._send(200, FORM, {"Set-Cookie": "JSESSIONID=%s; Path=/; HttpOnly" % secrets.token_hex(12)})
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(errors="replace"))
        raw = self.requestline.split(" ")[1]
        cookie = self.headers.get("Cookie", "")
        if not raw.startswith("/;JSESSIONID=") or "loginPanel:loginForm" not in raw or "JSESSIONID=" not in cookie:
            return self._send(404, "Not found")
        sid = cookie.split("JSESSIONID=")[1].split(";")[0]
        ok = MODE == "anylogin" or (
            MODE == "vuln" and form.get("userName") == ["supervisor"] and form.get("password") == ["supervisor"])
        if ok:
            return self._send(302, "", {"Location": "/home", "Set-Cookie": "JSESSIONID=%s; Path=/; HttpOnly" % sid})
        self._send(200, FORM)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
