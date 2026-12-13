#!/usr/bin/env python3
"""GitLab uninitialized-admin mock. GL_MODE: vuln (fresh install: /users/sign_in redirects to the change-password form
with a reset token), patched (normal sign-in page), echo (password form served for any /users/password/edit request,
sign_in redirects too -> no-token control suppresses)."""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("GL_MODE", "patched")
SESSIONS = {}
FORM = (b"<html><body><h1>Change your password</h1><label>New password</label>"
        b"<label>Confirm new password</label></body></html>")
SIGNIN = b"<html><body><h1>Sign in</h1><input name=\"user[login]\"></body></html>"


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
            if k == "_gitlab_session":
                return v
        return ""

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/users/sign_in":
            if MODE in ("vuln", "echo"):
                sid = secrets.token_hex(8)
                tok = secrets.token_hex(10)
                SESSIONS[sid] = tok
                return self._send(302, extra=[("Location", "/users/password/edit?reset_password_token=%s" % tok),
                                              ("Set-Cookie", "_gitlab_session=%s; path=/; HttpOnly" % sid)])
            return self._send(200, SIGNIN, [("Set-Cookie", "_gitlab_session=%s; path=/" % secrets.token_hex(8))])
        if u.path == "/users/password/edit":
            if MODE == "echo":
                return self._send(200, FORM)
            tok = (parse_qs(u.query).get("reset_password_token") or [""])[0]
            if MODE == "vuln" and self._sid() in SESSIONS and SESSIONS[self._sid()] == tok:
                return self._send(200, FORM)
            return self._send(302, extra=[("Location", "/users/sign_in")])
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
