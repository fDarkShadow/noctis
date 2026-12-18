#!/usr/bin/env python3
"""Tickets CAD guest login + tables.php mock.

TCAD_MODE
  vuln     guest/guest logs in (302 -> main.php?log_in=1); tables.php lists tables only with a logged-in session
  patched  the guest account is refused (login answers 200)
  anylogin every password is accepted (the random-password control must catch it)
  open     tables.php lists the tables without any session (the no-session control must catch it)
"""
import os
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TCAD_MODE", "patched")
SESS = "PHPSESSID=noctistcad1234567890"
authed = set()
LISTING = "<html><body><h2>Available 'tickets ' tables</h2><a href=\"#\" onclick=\"document.f.submit();\"> user</a></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, extra=None):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        p = urlparse(self.path).path
        ck = self.headers.get("Cookie", "")
        if p.endswith("/main.php"):
            return self._send(200, "<html><body>Welcome to Tickets</body></html>", {"Set-Cookie": SESS + "; path=/"})
        if p.endswith("/tables.php"):
            if MODE == "open" or (MODE in ("vuln", "anylogin") and SESS in ck and SESS in authed):
                return self._send(200, LISTING)
            return self._send(200, "<html><body>Please log in</body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        p = urlparse(self.path).path
        n = int(self.headers.get("Content-Length", "0"))
        form = parse_qs(self.rfile.read(n).decode())
        if p.endswith("/main.php"):
            user = form.get("frm_user", [""])[0]
            pw = form.get("frm_passwd", [""])[0]
            ok = MODE in ("vuln", "open") and user == "guest" and pw == "guest" or MODE == "anylogin"
            if ok:
                authed.add(SESS)
                return self._send(302, "", {"Location": "main.php?log_in=1"})
            return self._send(200, "<html><body>Login failed</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
