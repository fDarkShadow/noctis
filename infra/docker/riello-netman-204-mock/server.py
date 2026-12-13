#!/usr/bin/env python3
"""Riello NetMan 204 mock. RN_MODE: vuln (admin/admin, eurek/eurek, fwupgrade/fwupgrade, user/user log in),
patched (all refused), acceptall (every login accepted -> random-login control suppresses).
The cookie is named "session: <id>" like the real card; one session at a time is not emulated."""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("RN_MODE", "patched")
ACCOUNTS = {"admin": "admin", "eurek": "eurek", "fwupgrade": "fwupgrade", "user": "user"}
SESSIONS = set()
LOGIN_FAIL = b"<html><body>Login failed</body></html>"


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
        c = self.headers.get("Cookie") or ""
        return c.split("session: ", 1)[1].strip() if c.startswith("session: ") else ""

    def do_GET(self):
        p = self.path.split("?")[0]
        if p == "/cgi-bin/changepwd.cgi":
            if self._sid() in SESSIONS and self._sid():
                return self._send(200, b"<html><body><h1>>Change password<</h1><a>>Logout<</a></body></html>")
            return self._send(200, b"<html><body>Please log in</body></html>")
        if p == "/cgi-bin/logout.cgi":
            SESSIONS.discard(self._sid())
            return self._send(200, b"bye")
        self._send(404, b"Not found")

    def do_POST(self):
        if self.path != "/cgi-bin/login.cgi":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        u = (f.get("username") or [""])[0]
        pw = (f.get("password") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and ACCOUNTS.get(u) == pw and u in ACCOUNTS):
            sid = secrets.token_hex(8)
            SESSIONS.add(sid)
            body = b"<html><script>var s='session:" + sid.encode() + b"'; window.location.replace('/');</script></html>"
            return self._send(200, body, [("Set-Cookie", "session: %s; path=/" % sid)])
        self._send(200, LOGIN_FAIL)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
