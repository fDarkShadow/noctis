#!/usr/bin/env python3
"""BlackStratus LOGStorm management interface mock. LS_MODE: vuln (webserviceuser/donotChangeOnInstall logs in),
patched (refused), acceptall (every login accepted -> random-credential control suppresses). Sessions per JSESSIONID."""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("LS_MODE", "patched")
SESSIONS = set()
LOGIN = b"<html><head><title>Login</title></head><body><form action=\"layout/j_security_check\"></form></body></html>"
CONSOLE = (b"<html><head><title>LOGStorm - System Management</title></head><body>"
           b"<a href=\"/tvs/logout\">Logout</a><button>Shutdown LOGStorm</button></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", extra=()):
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "JSESSIONID":
                return v
        return ""

    def do_GET(self):
        if self.path.split("?")[0] != "/tvs/SysMgmt.do":
            return self._send(404, b"Not found")
        if self._sid() in SESSIONS:
            return self._send(200, CONSOLE)
        return self._send(200, LOGIN, [("Set-Cookie", "JSESSIONID=%s; Path=/tvs; Secure; HttpOnly" % secrets.token_hex(12))])

    def do_POST(self):
        if self.path != "/tvs/layout/j_security_check":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        u = (f.get("j_username") or [""])[0]
        pw = (f.get("j_password") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and u == "webserviceuser" and pw == "donotChangeOnInstall"):
            if self._sid():
                SESSIONS.add(self._sid())
            return self._send(303, extra=[("Location", "/tvs/SysMgmt.do")])
        self._send(200, b"<html><body>Login failed</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
