#!/usr/bin/env python3
"""NatterChat 1.1 mock (classic ASP chat) — home.asp, login.asp, admin/home.asp.

Product facts (source not public, vendor gone; EDB-7172/7175/7179, NVD):
  - home.asp is the landing page: "Welcome to NatterChat", the version, and the
    login form (txtUsername / txtPassword) posting to login.asp.
  - admin/home.asp ("Natterchat Administration - Home") does not check that the
    caller is a logged-in administrator (CVE-2008-7047).
  - login.asp concatenates txtUsername and txtPassword into its SQL query
    (CVE-2008-7049); ' or '1'='1 as password logs in.
The login query really runs, on an in-memory SQLite table (a broken query = no row).
A good login answers 302 -> rooms.asp with a session cookie; a bad one 302 -> home.asp?err=1
(an assumption: the real reply pages are not public).

NATTER_MODE:
  vuln          — both bugs.
  version_only  — NatterChat 1.1 shown, but admin/home.asp asks for a login and the
                  login query is parameterised (only the version identifies the release).
  waf           — vulnerable code behind a WAF that answers 403 to an always-true
                  ' or 'x'='x condition (and no version shown): must give no finding.
  patched       — a hardened install: admin check, parameterised login, no version shown.
NATTER_DIR: install directory prefix (default "/natterchat"; "" = web root).
"""
import os
import random
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NATTER_MODE", "patched")
DIR = os.environ.get("NATTER_DIR", "/natterchat")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE tblUsers (UserID INTEGER, Username TEXT, Password TEXT, IsAdmin INTEGER)")
DB.executemany("INSERT INTO tblUsers VALUES (?, ?, ?, ?)",
               [(1, "admin", "N4tterAdm", 1), (2, "bob", "b0bpass", 0)])

VER = "" if MODE in ("patched", "waf") else "<br>NatterChat Version 1.1"

TAUTO = re.compile(r"'\s*or\s*'([^']*)'\s*=\s*'([^']*)", re.I)

HOME = """<html><head><title>NatterChat</title></head>
<body><h2>Welcome to NatterChat</h2>{err}
<form action="login.asp" method="post">
Username: <input type="text" name="txtUsername"><br>
Password: <input type="password" name="txtPassword"><br>
<input type="submit" value="Login"></form>
<a href="register.asp">Register</a>
<p><small>Powered by NatterChat{ver}</small></p></body></html>"""

ADMIN = """<html><head><title>Natterchat Administration - Home</title></head>
<body><h1>Natterchat Administration - Home</h1>
<ul><li><a href="rooms.asp">Rooms</a></li><li><a href="messages.asp">Messages</a></li>
<li><a href="users.asp">Users</a></li></ul></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path)

    def do_GET(self):
        u = self._path()
        p = u.path
        if p in (DIR + "/", DIR + "/home.asp", DIR + "/default.asp"):
            err = "<p><b>Invalid username or password</b></p>" if "err=1" in u.query else ""
            self._send(200, HOME.format(err=err, ver=VER))
        elif p == DIR + "/admin/home.asp":
            if MODE == "vuln":
                self._send(200, ADMIN)
            else:
                self._send(302, "", headers=[("Location", DIR + "/home.asp")])
        else:
            self._send(404, "<h1>404 - File or directory not found.</h1>")

    def _rows(self, user, pw):
        if MODE in ("vuln", "waf"):
            q = ("SELECT UserID FROM tblUsers WHERE Username='%s' AND Password='%s'"
                 % (user, pw))
            try:
                return DB.execute(q).fetchall()
            except sqlite3.Error:
                return []
        return DB.execute("SELECT UserID FROM tblUsers WHERE Username=? AND Password=?",
                          (user, pw)).fetchall()

    def do_POST(self):
        u = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if u.path != DIR + "/login.asp":
            return self._send(404, "<h1>404 - File or directory not found.</h1>")
        user = form.get("txtUsername", [""])[0]
        pw = form.get("txtPassword", [""])[0]
        if MODE == "waf":
            for f in (user, pw):
                m = TAUTO.search(f)
                if m and m.group(1) == m.group(2):
                    return self._send(403, "<h1>403 Forbidden</h1>")
        if self._rows(user, pw):
            sid = "%032x" % random.getrandbits(128)
            self._send(302, "", headers=[("Location", DIR + "/rooms.asp"),
                                         ("Set-Cookie", "ASPSESSIONIDNATTER=" + sid + "; path=/")])
        else:
            self._send(302, "", headers=[("Location", DIR + "/home.asp?err=1")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
