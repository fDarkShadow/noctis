#!/usr/bin/env python3
"""pfSense web GUI default-credentials mock (admin / pfsense, no CVE).

PFSENSE_MODE:
  vuln     admin / pfsense logs in (CSRF token + session cookie enforced), others stay on the login page
  patched  every login is refused
  echo     honeypot: any credentials log in (and the dashboard is shown to anyone with a cookie)
"""
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl

from mocklib import serve

MODE = os.environ.get("PFSENSE_MODE", "patched")
SESSIONS = {}  # cookie value -> {"token": str, "auth": bool}

LOGIN = (
    "<html><head><title>pfSense - Login</title>"
    '<script type="text/javascript">var csrfMagicToken = "%s";var csrfMagicName = "__csrf_magic";</script>'
    "</head><body><form method='post'>Sign In</form></body></html>"
)
DASH = "<html><head><title>pfSense.home.arpa - Status: Dashboard</title></head><body>Dashboard</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, cookie=None, location=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        if cookie:
            self.send_header("Set-Cookie", "PHPSESSID=%s; path=/; HttpOnly" % cookie)
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _session(self):
        for part in self.headers.get("Cookie", "").split(";"):
            k, _, v = part.strip().partition("=")
            if k == "PHPSESSID" and v in SESSIONS:
                return v
        return None

    def _login_page(self):
        sid = secrets.token_hex(8)
        tok = "magic:" + secrets.token_hex(8)
        SESSIONS[sid] = {"token": tok, "auth": False}
        self._send(200, LOGIN % tok, cookie=sid)

    def do_GET(self):
        if self.path.split("?")[0] != "/":
            return self._send(404, "Not found")
        sid = self._session()
        if sid and SESSIONS[sid]["auth"]:
            return self._send(200, DASH)
        self._login_page()

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        form = dict(parse_qsl(self.rfile.read(n).decode(errors="replace"), keep_blank_values=True))
        sid = self._session()
        if self.path.split("?")[0] != "/" or not sid or form.get("__csrf_magic") != SESSIONS[sid]["token"]:
            return self._send(403, "<html><body>CSRF check failed</body></html>")
        user, pw = form.get("usernamefld", ""), form.get("passwordfld", "")
        if MODE == "echo" or (MODE == "vuln" and user == "admin" and pw == "pfsense"):
            SESSIONS[sid]["auth"] = True
            return self._send(302, "", cookie=sid, location="/")
        self._send(200, LOGIN % SESSIONS[sid]["token"] + "<!-- Username or Password incorrect -->")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
