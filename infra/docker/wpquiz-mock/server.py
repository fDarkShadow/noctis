#!/usr/bin/env python3
"""wpQuiz 2.7 mock — admin.php administration login (CVE-2010-3608).

wpQuiz (wireplastik.com) is gone and no source copy is reachable: the login query below
is the shape the public advisory (EDB-15075, ' or '1=1 in both fields) and the reference
check (user= / pass= POST to admin.php, ">Administration Panel" / "AdminCP" in the reply)
imply. Page shapes follow the WhatWeb wpQuiz plugin (title "wpQuiz >> Login - wpQuiz",
"Powered by wpQuiz" footer). The query really runs, on an in-memory SQLite table
(a broken query = no row).

WPQUIZ_MODE:
  vuln         — both fields concatenated into
                 SELECT * FROM users WHERE username='$user' AND password='$pass'.
  vuln_md5     — the password is hashed (md5) before the query: only the user field
                 can be injected (the "-- -" comment drops the password check).
  vuln_paren   — vuln, WHERE clause wrapped in parentheses: a "-- -" comment also drops
                 the closing parenthesis (syntax error), only comment-free payloads work.
  vuln_dropctl — vuln, but a login holding an always-false N=M condition gets no reply
                 (connection closed), to exercise the control-lost branch.
  magicquotes  — the vulnerable code under magic_quotes_gpc: every quote arrives escaped.
  anylogin     — (control case) any POST answers with the administration panel.
  patched      — hardened install: prepared statement (only wpadmin / Adm1nPass logs in).
WPQUIZ_DIR: install directory prefix (default "/wpQuiz/upload"; "" = web root).
"""
import hashlib
import os
import re
import socket
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WPQUIZ_MODE", "patched")
DIR = os.environ.get("WPQUIZ_DIR", "/wpQuiz/upload")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT, admin INTEGER)")
DB.execute("INSERT INTO users VALUES (1, 'wpadmin', ?, 1)",
           (hashlib.md5(b"Adm1nPass").hexdigest() if MODE == "vuln_md5" else "Adm1nPass",))

FALSE_COND = re.compile(r"' or '?(\d+)'?='?(\d+)'?")

HEAD = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">
<html><head><title>wpQuiz >> {title} - wpQuiz</title>
<link rel="stylesheet" href="style.css" type="text/css" /></head>
<body><div class="main">
<span class='big'><b><img src='img/mainlogo.png' alt='wpQuiz' /> 2.7</b></span>
"""
FOOT = """<div class='small' style='text-align: center;'>Powered by wpQuiz</div>
</div></body></html>"""

LOGIN_FORM = """<div class="pagehead"><span class="big"><b>Login</b></span></div>
{msg}<form action="{action}" method="post">
Username: <input type="text" name="user" /><br />
Password: <input type="password" name="pass" /><br />
<input type="submit" value="Login" />
</form>
"""

PANEL = """<div class="pagehead"><span class="big"><b>Administration Panel</b></span></div>
<a href="admin.php?do=sets">Question sets</a> | <a href="admin.php?do=users">Users</a> |
<a href="admin.php">AdminCP</a> | <a href="index.php?do=logout">Logout</a>
<p>Welcome back, {user}.</p>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def _login(self, action, msg=""):
        return (HEAD.format(title="Login") + LOGIN_FORM.format(action=action, msg=msg)
                + FOOT)

    def do_GET(self):
        p = self._path()
        if p in (DIR + "/", DIR + "/index.php"):
            self._send(200, self._login(DIR + "/index.php"))
        elif p == DIR + "/admin.php":
            self._send(200, self._login(DIR + "/admin.php"))
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _rows(self, user, pw):
        if MODE == "patched":
            q = "SELECT * FROM users WHERE username = ? AND password = ? AND admin = 1"
            return DB.execute(q, (user, pw)).fetchall()
        if MODE == "magicquotes":
            # addslashes(): in MySQL \' stays inside the literal; '' is SQLite's equivalent.
            user, pw = user.replace("'", "''"), pw.replace("'", "''")
        if MODE == "vuln_md5":
            pw = hashlib.md5(pw.encode("latin-1")).hexdigest()
        q = ("SELECT * FROM users WHERE username='" + user + "' AND password='" + pw
             + "' AND admin=1")
        if MODE == "vuln_paren":
            q = ("SELECT * FROM users WHERE (username='" + user + "' AND password='" + pw
                 + "') AND admin=1")
        try:
            return DB.execute(q).fetchall()
        except sqlite3.Error:
            return []

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        if p != DIR + "/admin.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        form = urllib.parse.parse_qs(raw, keep_blank_values=True)
        user = form.get("user", [""])[0]
        pw = form.get("pass", [""])[0]
        if MODE == "vuln_dropctl":
            m = FALSE_COND.search(user) or FALSE_COND.search(pw)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                return
        rows = [] if MODE == "anylogin" else self._rows(user, pw)
        if MODE == "anylogin" or rows:
            name = rows[0][1] if rows else "admin"
            self._send(200, HEAD.format(title="Administration") + PANEL.format(user=name)
                       + FOOT)
        else:
            self._send(200, self._login(DIR + "/admin.php",
                                        "<b>Invalid username or password.</b><br />"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
