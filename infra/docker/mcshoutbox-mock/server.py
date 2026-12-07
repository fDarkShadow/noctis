#!/usr/bin/env python3
"""MCshoutbox 1.1 mock — <dir>/shoutbox.php, <dir>/scr_login.php, <dir>/admin_login.php.

Vulnerable code (MCshoutbox 1.1): scr_login.php concatenates the POSTed username and
password into
  SELECT * FROM users WHERE username='$username' AND password='$password'
(magic_quotes_gpc off) and redirects to admin.php when a row matches; admin_login.php
prints its loginerror parameter unescaped. The query really runs, on an in-memory SQLite
table holding one account (a broken query = no row, no redirect).

MCS_MODE:
  vuln         — query concatenated, loginerror reflected raw.
  vuln_dropctl — vuln, but a login holding a false 'a'='b' condition gets no reply.
  anylogin     — (control case) every login redirects to admin.php.
  patched      — magic_quotes_gpc on / output escaped: quotes escaped, loginerror HTML-escaped.
MCS_DIR: install directory (default "/MCshoutBox"; "" = web root).
"""
import html
import os
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MCS_MODE", "patched")
DIR = os.environ.get("MCS_DIR", "/MCshoutBox")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT)")
DB.execute("INSERT INTO users VALUES (1, 'admin', 'f3b2c9a41d')")

SHOUTBOX = """<html><head><title>MCshoutBox</title></head><body>
<table><tr><td class="head">Shoutbox</td></tr>
<tr><td>no shouts yet</td></tr></table>
<a href="admin_login.php">admin</a></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        if u.path == DIR + "/shoutbox.php":
            self._send(200, SHOUTBOX)
        elif u.path == DIR + "/admin_login.php":
            err = urllib.parse.parse_qs(u.query).get("loginerror", [""])[0]
            if MODE == "patched":
                err = html.escape(err)
            self._send(200, "<html><body><form method=post action=scr_login.php>"
                            f"<font color=red>{err}</font>"
                            "<input name=username><input name=password type=password>"
                            "</form></body></html>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        u = urllib.parse.urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if u.path != DIR + "/scr_login.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        user = form.get("username", [""])[0]
        pw = form.get("password", [""])[0]
        if MODE == "vuln_dropctl" and "'a'='b" in user:
            self.close_connection = True
            return
        if MODE == "patched":
            user, pw = user.replace("'", "\\'"), pw.replace("'", "\\'")
        if MODE == "anylogin":
            rows = 1
        else:
            try:
                rows = len(DB.execute("SELECT * FROM users WHERE username='%s' AND password='%s'"
                                      % (user.replace("\\'", "''"), pw.replace("\\'", "''"))).fetchall())
            except sqlite3.Error:
                rows = 0
        if rows >= 1:
            self._send(302, "", extra={"Location": "admin.php"})
        else:
            self._send(302, "", extra={"Location": "admin_login.php?loginerror=Wrong+username+or+password"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
