#!/usr/bin/env python3
"""Mock for the OTRS agent interface default credentials.

OTRS_MODE
  vuln      : root@localhost / root logs in (OTRS before 5).
  vuln_changeme : root@localhost / changeme logs in (container image).
  patched   : no default password works (login page again).
  acceptall : any login works (control must catch it).
  nobrand   : accepts the default login but the page never says OTRS.
Pages live under /otrs/index.pl only; every other path answers 404.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("OTRS_MODE", "patched")
TOKEN = "a1b2c3d4e5f60718"


def ok(user, pw):
    if MODE == "acceptall":
        return True
    if user.lower() != "root@localhost":
        return False
    return (MODE in ("vuln", "nobrand") and pw == "root") or (MODE == "vuln_changeme" and pw == "changeme")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login_page(self, msg=""):
        brand = "Login" if MODE == "nobrand" else "Login - OTRS"
        self._send(200, "<html><head><title>%s</title></head><body>%s<form method=post>Welcome to OTRS</form></body></html>"
                   % (brand, msg) if MODE != "nobrand" else "<html><head><title>Login</title></head><body>%s<form method=post></form></body></html>" % msg)

    def do_GET(self):
        if self.path.split("?")[0] != "/otrs/index.pl":
            self._send(404, "not found")
        elif "OTRSAgentInterface=" + TOKEN in self.headers.get("Cookie", ""):
            self._send(200, "<html><head><title>Dashboard - OTRS</title></head><body>"
                            "Logout (You are logged in as Admin OTRS)</body></html>")
        else:
            self._login_page()

    def do_POST(self):
        if self.path.split("?")[0] != "/otrs/index.pl":
            self._send(404, "not found")
            return
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        user = (form.get("User") or [""])[0]
        pw = (form.get("Password") or [""])[0]
        if ok(user, pw):
            self._send(302, "", {"Location": "index.pl", "Set-Cookie": "OTRSAgentInterface=%s; path=/; HttpOnly" % TOKEN})
        else:
            self._login_page("Login failed! Your user name or password was entered incorrectly.")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
