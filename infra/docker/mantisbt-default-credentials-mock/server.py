#!/usr/bin/env python3
"""Mock for the MantisBT default administrator credentials.

MANTIS_MODE
  vuln      : administrator / root logs in (302 + MANTIS_STRING_COOKIE).
  patched   : the default password is refused (302 back to login_page.php).
  acceptall : every login gets a session cookie (control must catch it).
  nobrand   : accepts the default login but the login page never names MantisBT.
Pages live under /login_page.php and /login.php only; every other path answers 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("MANTIS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] != "/login_page.php":
            self._send(404, "not found")
        elif MODE == "nobrand":
            self._send(200, "<html><head><title>Login</title></head><body><form></form></body></html>")
        else:
            self._send(200, "<html><head><title>MantisBT</title></head><body><form action=login.php></form></body></html>")

    def do_POST(self):
        if self.path.split("?")[0] != "/login.php":
            self._send(404, "not found")
            return
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        user = (form.get("username") or [""])[0]
        pw = (form.get("password") or [""])[0]
        good = MODE == "acceptall" or (MODE in ("vuln", "nobrand") and user == "administrator" and pw == "root")
        if good:
            self._send(302, "", {"Location": "login_cookie_test.php?return=index.php",
                                 "Set-Cookie": "MANTIS_STRING_COOKIE=0123456789abcdef; path=/; HttpOnly"})
        else:
            self._send(302, "", {"Location": "login_page.php?error=1&username=" + user + "&return=index.php"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
