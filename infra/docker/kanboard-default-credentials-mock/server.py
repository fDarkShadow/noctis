#!/usr/bin/env python3
"""Kanboard login mock. KB_MODE: vuln (admin/admin logs in), patched (admin/admin refused),
acceptall (every login accepted -> random-password control suppresses). CSRF tokens are single use, sessions per cookie."""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("KB_MODE", "patched")
TOKENS = {}      # session id -> csrf token
SESSIONS = set()  # logged-in session ids


def login_page(tok):
    return ("<html><head><title>Kanboard</title></head><body><form method=\"post\">"
            "<input type=\"hidden\" name=\"csrf_token\" value=\"%s\"><input name=\"username\">"
            "<input type=\"password\" name=\"password\"></form></body></html>" % tok).encode()


APP = b"<html><head><title>Kanboard</title></head><body><a href=\"?controller=auth&action=logout\">Logout</a><h1>Dashboard</h1></body></html>"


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
            if k == "KB_SID":
                return v
        return ""

    def _ctl(self, q):
        return (q.get("controller") or [""])[0].lower(), (q.get("action") or [""])[0].lower()

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != "/":
            return self._send(404, b"Not found")
        c, a = self._ctl(parse_qs(u.query))
        if c in ("auth", "authcontroller") and a == "login":
            sid = secrets.token_hex(8)
            TOKENS[sid] = secrets.token_hex(16)
            return self._send(200, login_page(TOKENS[sid]), [("Set-Cookie", "KB_SID=%s; path=/; HttpOnly" % sid)])
        if c in ("app", "dashboardcontroller"):
            if self._sid() in SESSIONS:
                return self._send(200, APP)
            return self._send(302, extra=[("Location", "?controller=auth&action=login")])
        self._send(404, b"Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        c, a = self._ctl(parse_qs(u.query))
        if u.path != "/" or c not in ("auth", "authcontroller") or a != "check":
            return self._send(404, b"Not found")
        n = int(self.headers.get("Content-Length") or 0)
        f = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        sid = self._sid()
        tok = (f.get("csrf_token") or [""])[0]
        if not sid or TOKENS.pop(sid, None) != tok:
            return self._send(403, b"Invalid CSRF token")
        user = (f.get("username") or [""])[0]
        pw = (f.get("password") or [""])[0]
        if MODE == "acceptall" or (MODE == "vuln" and user == "admin" and pw == "admin"):
            SESSIONS.add(sid)
            return self._send(302, extra=[("Location", "?controller=app")])
        TOKENS[sid] = secrets.token_hex(16)
        self._send(200, login_page(TOKENS[sid]).replace(b"<form", b"<p>Bad username or password</p><form"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
