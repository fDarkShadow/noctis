#!/usr/bin/env python3
"""D-Link DSR (Unified Services Router) web admin mock — CVE-2013-5945.

vuln:    the platform.cgi login checks the password with a concatenated SQL
         query (... WHERE username='<u>' AND password='<p>'), so the password
         ' or 'a'='a makes the WHERE clause true and logs in as admin. The
         emulation evaluates the injected OR clause, so a false condition
         (' or 'a'='b) is still rejected — as on the real SQL.
patched: the password is compared as a literal (fixed firmware).
anypass: broken build that logs in with any password (no SQLi) — exercises
         the feed's "accepts an invalid password" branch.

Like the device, only one admin session may be open: a second successful
login answers "User already logged in" until the session logs out
(GET platform.cgi?page=index.htm).

DSR_CGI_DIR (default /scgi-bin/) is the directory platform.cgi lives in;
"/" serves it from the web root instead.
DSR_PRELOGGED=1 starts with an admin session already open.
"""
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("DSR_MODE", "patched")
CGI = os.environ.get("DSR_CGI_DIR", "/scgi-bin/") + "platform.cgi"
ADMIN_PASSWORD = "Adm1n-N0t-Guessable"
STATE = {"session": "prelogged" if os.environ.get("DSR_PRELOGGED") == "1" else None}

HEAD = (
    "<html><head><title>D-Link Corporation. | WIRELESS N UNIFIED SERVICES ROUTER</title></head>"
    "<body><div id=\"hdr\">Unified Services Router - DSR-250N</div>"
)

LOGIN = (
    HEAD
    + '<form method="post" action="platform.cgi">'
    '<input type="hidden" name="thispage" value="index.htm">'
    '<input name="Users.UserName"><input type="password" name="Users.Password">'
    '<input type="submit" name="button.login.Users.deviceStatus" value="Login">'
    "</form>{msg}</body></html>"
)

STATUS = (
    HEAD
    + '<ul id="menu"><li><a href="?page=adminSettings.htm">ADMINISTRATION</a></li>'
    '<li><a href="?page=index.htm">Logout</a></li></ul>'
    "<h1>Device Status</h1></body></html>"
)

INJECTION = re.compile(r"^(.*?)' or '(.*)'='(.*)$", re.IGNORECASE | re.DOTALL)


def password_ok(user, password):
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
    server_version = "Embedded HTTP Server."
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", cookie=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == CGI:
            if query == "page=index.htm":
                STATE["session"] = None  # logout
            self._send(200, LOGIN.format(msg=""))
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        path = self.path.split("?", 1)[0]
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("latin-1") if length else ""
        if path != CGI:
            self._send(404, "Not found", "text/plain")
            return
        form = parse_qs(data, keep_blank_values=True)
        user = form.get("Users.UserName", [""])[0]
        password = form.get("Users.Password", [""])[0]
        if not password_ok(user, password):
            self._send(200, LOGIN.format(msg='<p class="err">Invalid username or password</p>'))
        elif STATE["session"]:
            self._send(200, LOGIN.format(msg="<p class=\"err\">User already logged in</p>"))
        else:
            STATE["session"] = secrets.token_hex(8)
            self._send(200, STATUS, cookie="TeamF1Login=" + STATE["session"] + "; path=/")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
