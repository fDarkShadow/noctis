#!/usr/bin/env python3
"""Mock Dell KACE K2000 SDA — CVE-2011-4046 hidden administrator account.

Vuln mode: the hidden account kbox / kbox1248163264128256 logs in. POST /_login
with it answers 302 and marks the kboxid session; GET /tasks with that session
shows the "Logged in as: kbox" banner.
Patched mode: the hidden account is rejected (login page re-rendered, 200).
Both modes: GET / issues a kboxid session cookie; GET /tasks without an
authenticated session redirects to /login.
"""
import os
import secrets
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("KACE_MODE", "patched") == "vuln"
HIDDEN = "kbox1248163264128256"
SESSIONS = {}  # kboxid -> authenticated bool


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _sid(self):
        for part in self.headers.get("Cookie", "").split(";"):
            part = part.strip()
            if part.startswith("kboxid="):
                return part[len("kboxid="):]
        return ""

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            sid = secrets.token_hex(16)
            SESSIONS[sid] = False
            self._send(200, "<html><title>KACE K2000 Systems Deployment Appliance</title>"
                       "<body>Login</body></html>",
                       extra=[("Set-Cookie", "kboxid=%s; path=/; HttpOnly" % sid)])
        elif path == "/tasks":
            if SESSIONS.get(self._sid()):
                self._send(200, "<html><body>Logged in as: kbox | <a href='/_logout'>Log Out</a>"
                           "<h1>Tasks</h1></body></html>")
            else:
                self._send(302, "", extra=[("Location", "/login")])
        else:
            self._send(404, "Not found")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        if path != "/_login":
            self._send(404, "Not found")
            return
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode(errors="replace"))
        user = form.get("LOGIN_NAME", [""])[0]
        pw = form.get("LOGIN_PASSWORD", [""])[0]
        sid = self._sid()
        if VULN_MODE and user == HIDDEN and pw == HIDDEN and sid in SESSIONS:
            SESSIONS[sid] = True
            self._send(302, "", extra=[("Location", "/tasks")])
        else:
            self._send(200, "<html><body>Login failed</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
