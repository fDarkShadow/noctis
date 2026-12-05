#!/usr/bin/env python3
"""Realty Web-Base 1.0 mock — admin/index.php + admin/admin.php.

Vulnerable code (EDB-8643, source not public): admin/admin.php builds
  SELECT * FROM admin WHERE user='$user' AND password='$password'
from the raw POST fields; a matching row shows the
"Realty Web-Base: Administration Center" page, otherwise the login form again.
The query really runs, on an in-memory SQLite table (a broken query = no row).

REALTY_MODE:
  vuln         — fields concatenated into the query.
  vuln_dropctl — vuln, but a login whose user name holds a false 'A'='B' condition gets
                 no reply (connection closed), to exercise the control-lost branch.
  magicquotes  — the vulnerable 1.0 code under magic_quotes_gpc: every quote in the
                 fields arrives escaped, so the injection cannot break out of the string
                 (only the version identifies the vulnerable release).
  anylogin     — (control case) any login shows the administration center.
  patched      — a hardened install: prepared statement (only admin / Adm1nPass logs in)
                 and a footer without the version number.
REALTY_DIR: install directory prefix (default "/cms"; "" = web root).
"""
import os
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("REALTY_MODE", "patched")
DIR = os.environ.get("REALTY_DIR", "/cms")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE admin (id INTEGER, user TEXT, password TEXT)")
DB.executemany("INSERT INTO admin VALUES (?, ?, ?)",
               [(1, "admin", "Adm1nPass"), (2, "agent", "s3cret")])

VER = "" if MODE == "patched" else " 1.0"

FALSE_COND = re.compile(r"' or '([^']*)'='([^']*)$")

INDEX = """<html><head><title>Realty Web-Base: Administration Login</title></head>
<body><center><h2>Administration Login</h2>
<form action="admin.php" method="post">
<table><tr><td>Username:</td><td><input type="text" name="user"></td></tr>
<tr><td>Password:</td><td><input type="password" name="password"></td></tr>
<tr><td colspan="2"><input type="submit" value="Login"></td></tr></table>
</form><br><small>{msg}Powered by Realty Webware{ver}</small></center></body></html>"""

CENTER = """<html><head><title>Realty Web-Base: Administration Center</title></head>
<body><h1>Realty Web-Base: Administration Center</h1>
<ul><li><a href="listings.php">Listings</a></li><li><a href="agents.php">Agents</a></li>
<li><a href="logout.php">Logout</a></li></ul></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "owner=deleted; path=/")
        self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def do_GET(self):
        p = self._path()
        if p in (DIR + "/admin/", DIR + "/admin/index.php", DIR + "/admin/admin.php"):
            self._send(200, INDEX.format(msg="", ver=VER))
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _rows(self, user, pw):
        if MODE == "anylogin":
            return 1
        try:
            if MODE == "magicquotes":  # quotes escaped: the value stays one literal
                user, pw = user.replace("'", "''"), pw.replace("'", "''")
            if MODE == "patched":
                q = DB.execute("SELECT * FROM admin WHERE user=? AND password=?", (user, pw))
            else:
                q = DB.execute(f"SELECT * FROM admin WHERE user='{user}' AND password='{pw}'")
            return len(q.fetchall())
        except sqlite3.Error:
            return 0  # broken query → mysql_num_rows(false)

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p != DIR + "/admin/admin.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        user = form.get("user", [""])[0]
        pw = form.get("password", [""])[0]
        if MODE == "vuln_dropctl":
            m = FALSE_COND.search(user)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                return
        if self._rows(user, pw) > 0:
            self._send(200, CENTER)
        else:
            self._send(200, INDEX.format(msg="Invalid username or password.<br>", ver=VER))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
