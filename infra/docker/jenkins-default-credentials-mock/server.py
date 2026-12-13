#!/usr/bin/env python3
"""Mock for the Jenkins default credentials.

JENKINS_MODE
  vuln      : admin / password logs in (302 + new JSESSIONID); /whoAmI/api/json shows the session.
  patched   : the default password is refused (302 to /loginError).
  acceptall : every login yields an authenticated session (the control must catch it).
  nobrand   : accepts the default login but the login page never names Jenkins.
Served under the root prefix only; every other path answers 404.
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("JENKINS_MODE", "patched")
SESSIONS = {}  # cookie value -> user


def cookie_value(header):
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k.startswith("JSESSIONID"):
            return v
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", extra=None, ct="text/html;charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/login":
            title = "Jenkins" if MODE != "nobrand" else "Sign in"
            sid = secrets.token_hex(8)
            SESSIONS[sid] = None
            self._send(200, "<html><head><title>Sign in [%s]</title></head><body><form action=j_spring_security_check></form></body></html>" % title,
                       [("Set-Cookie", "JSESSIONID.abc123=%s; Path=/; HttpOnly" % sid)])
        elif path == "/whoAmI/api/json":
            user = SESSIONS.get(cookie_value(self.headers.get("Cookie")))
            if user:
                body = '{"_class":"hudson.security.WhoAmI","authenticated":true,"name":"%s"}' % user
            else:
                body = '{"_class":"hudson.security.WhoAmI","authenticated":true,"anonymous":true,"name":"anonymous"}'
            self._send(200, body, ct="application/json")
        else:
            self._send(404, "not found")

    def do_POST(self):
        if self.path.split("?")[0] != "/j_spring_security_check":
            self._send(404, "not found")
            return
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = parse_qs(self.rfile.read(n).decode(), keep_blank_values=True)
        user = (form.get("j_username") or [""])[0]
        pw = (form.get("j_password") or [""])[0]
        good = MODE == "acceptall" or (MODE in ("vuln", "nobrand") and user == "admin" and pw == "password")
        if good:
            sid = secrets.token_hex(8)
            SESSIONS[sid] = user
            self._send(302, "", [("Location", "/"), ("Set-Cookie", "JSESSIONID.abc123=%s; Path=/; HttpOnly" % sid)])
        else:
            self._send(302, "", [("Location", "/loginError")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
