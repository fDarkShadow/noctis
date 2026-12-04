#!/usr/bin/env python3
"""Tecnovision DlxSpot (DLX Spot Player4) web admin mock — CVE-2017-12930.

vuln:    /verify.php builds the login query by string concatenation
         (... WHERE username='<u>' AND password='<p>'), so a password of
         x' or 'x'='x makes the WHERE clause true and logs in as admin.
         The emulation evaluates the injected OR clause, so a false
         condition (x' or 'x'='y) is still rejected — as on the real SQL.
patched: the password is compared as a literal (parameterised query).
anypass: broken build that logs in with any password (no SQLi) — exercises
         the feed's "accepts an invalid password" branch.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DLXSPOT_MODE", "patched")
ADMIN_PASSWORD = "Adm1n-N0t-Guessable"

INDEX = (
    "<html><head><title>Dlxplayer</title></head><body>"
    '<table><tr><td class="grassetto"><b>DlxSpot</b> Release <b>1.5.10</b></td></tr></table>'
    '<form method="post" action="verify.php">'
    '<input name="loginusername"><input type="password" name="loginpassword">'
    '<input type="submit" name="save" value=" LOGIN "></form></body></html>'
)

PLAYER = (
    "<html><head><title>Dlxplayer</title></head>"
    '<frameset rows="80,*"><frame src="menu.php"><frame src="playlist.php"></frameset></html>'
)

INJECTION = re.compile(r"^(.*?)' or '(.*)'='(.*)$", re.IGNORECASE | re.DOTALL)


def login_ok(user, password):
    if user != "admin":
        return False
    if MODE == "anypass":
        return True
    if password == ADMIN_PASSWORD:
        return True
    if MODE == "vuln":
        m = INJECTION.match(password)
        if m:
            return m.group(1) == ADMIN_PASSWORD or m.group(2) == m.group(3)
    return False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.php"):
            self._send(200, INDEX)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("latin-1") if length else ""
        if path != "/verify.php":
            self._send(404, "Not found", "text/plain")
            return
        form = parse_qs(data, keep_blank_values=True)
        user = form.get("loginusername", [""])[0]
        password = form.get("loginpassword", [""])[0]
        if login_ok(user, password):
            self._send(200, PLAYER)
        else:
            self._send(200, INDEX.replace("<body>", "<body><p>Login failed</p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
