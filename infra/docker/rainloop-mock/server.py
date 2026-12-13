#!/usr/bin/env python3
"""RainLoop Webmail mock — admin default credentials (admin / 12345).

GET  /?/AdminAppData        -> JSON with "Token":"<hex>" and Set-Cookie rltoken=<hex>
POST /?/Ajax/&q[]=/0/       -> AdminLogin action: Result true only for the
                               accepted password and a matching token/cookie.
Also served under /rainloop.

RAINLOOP_MODE:
  vuln     admin/12345 is accepted
  patched  the admin password was changed: every login is refused
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("RAINLOOP_MODE", "patched")
BASE = "/rainloop"
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8", cookie=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", f"rltoken={cookie}; path=/; HttpOnly")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        p = self.path
        if p.startswith(BASE + "/"):
            p = p[len(BASE):]
        return p

    def do_GET(self):
        p = self._route()
        if p.startswith("/?/AdminAppData"):
            tok = secrets.token_hex(16)
            ck = secrets.token_hex(16)
            SESSIONS[ck] = tok
            return self._send(200, '{"Action":"AdminAppData","Result":{"Token":"%s"}}' % tok, cookie=ck)
        return self._send(404, "Not found", "text/plain")

    def do_POST(self):
        p = self._route()
        n = int(self.headers.get("Content-Length", 0) or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p.startswith("/?/Ajax/"):
            cookie = ""
            for part in self.headers.get("Cookie", "").split(";"):
                k, _, v = part.strip().partition("=")
                if k == "rltoken":
                    cookie = v
            tok = form.get("XToken", [""])[0]
            ok = (
                MODE == "vuln"
                and SESSIONS.get(cookie) == tok
                and form.get("Login", [""])[0] == "admin"
                and form.get("Password", [""])[0] == "12345"
            )
            if ok:
                return self._send(200, '{"Action":"AdminLogin","Result":true}')
            return self._send(200, '{"Action":"AdminLogin","Result":false,"ErrorCode":1}')
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
