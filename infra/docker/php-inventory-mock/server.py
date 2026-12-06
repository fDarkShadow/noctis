#!/usr/bin/env python3
"""PHP Inventory mock (PHP + MySQL) — index.php login page.

Product facts (NVD CVE-2009-4597): the login form of index.php posts `user` / `pass`, whose
values reach the login SQL query unescaped. A good login answers 302 -> index.php (now the
logged-in page); a bad one re-renders the login page (200) with an error message.
The login query really runs, on an in-memory SQLite table (a broken query = no row).

PHPINV_MODE:
  vuln             — injectable login, WHERE user='$u' AND pass='$p'.
  pwfirst          — injectable login, WHERE pass='$p' AND user='$u' (other order).
  always_redirect  — parameterised login that redirects every POST to index.php: no finding.
  patched          — parameterised login query.
PHPINV_DIR: install directory prefix (default "" = web root).
"""
import os
import random
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPINV_MODE", "patched")
DIR = os.environ.get("PHPINV_DIR", "")
INJECTABLE = MODE in ("vuln", "pwfirst")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (user_id INTEGER, user TEXT, pass TEXT)")
DB.executemany("INSERT INTO users VALUES (?, ?, ?)",
               [(1, "admin", "1nv3nt0ry!"), (2, "clerk", "s3cret")])

LOGIN = """<html><head><title>PHP Inventory - Login</title></head>
<body><h2>PHP Inventory</h2>{msg}
<form method="post" action="index.php">
User: <input type="text" name="user"><br>
Password: <input type="password" name="pass"><br>
<input type="submit" value="Login"></form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urllib.parse.urlsplit(self.path).path in (DIR + "/", DIR + "/index.php"):
            self._send(200, LOGIN.format(msg=""))
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _rows(self, user, pw):
        if INJECTABLE:
            if MODE == "pwfirst":
                q = "SELECT user_id FROM users WHERE pass='%s' AND user='%s'" % (pw, user)
            else:
                q = "SELECT user_id FROM users WHERE user='%s' AND pass='%s'" % (user, pw)
            try:
                return DB.execute(q).fetchall()
            except sqlite3.Error:
                return []
        return DB.execute("SELECT user_id FROM users WHERE user=? AND pass=?", (user, pw)).fetchall()

    def do_POST(self):
        if urllib.parse.urlsplit(self.path).path != DIR + "/index.php":
            return self._send(404, "<h1>Not Found</h1>")
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        user = form.get("user", [""])[0]
        pw = form.get("pass", [""])[0]
        if MODE == "always_redirect" or self._rows(user, pw):
            return self._send(302, "", headers=[
                ("Location", "index.php"),
                ("Set-Cookie", "PHPSESSID=%032x; path=/" % random.getrandbits(128))])
        self._send(200, LOGIN.format(msg="<p><b>Invalid user or password</b></p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
