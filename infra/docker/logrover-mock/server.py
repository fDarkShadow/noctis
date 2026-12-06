#!/usr/bin/env python3
"""LogRover 2.3.3 mock (classic ASP log analysis web UI) — login.asp.

Product facts (commercial, source not public, no fix released; DDIVRT-2009-26, NVD
CVE-2009-3532, the public reference check):
  - /LogRover/login.asp is the login screen, form fields uname / pword.
  - login.asp concatenates uname and pword into its SQL login query.
  - A good login leads to index1.asp; a bad one shows "Invalid Username or Password".
The login query really runs, on an in-memory SQLite table (a broken query = no row).
A good login answers like ASP's Response.Redirect: 302 -> index1.asp with the IIS
"Object moved" body; a bad one re-renders login.asp (200) with the error.

LOGROVER_MODE:
  vuln          — injectable login.
  alt_landing   — injectable login whose good login goes to another page (main.asp):
                  only the generic outcome differential can see it (QoD 75).
  waf           — injectable login behind a WAF that answers 403 to an always-true
                  ' OR 'x'='x condition: must give no finding.
  always_index  — parameterised login whose page always links to index1.asp and answers
                  every POST without the error text (the reference check's FP shape):
                  must give no finding.
  patched       — parameterised login query.
LOGROVER_DIR: install directory prefix (default "/LogRover"; "" = web root).
"""
import os
import random
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LOGROVER_MODE", "patched")
DIR = os.environ.get("LOGROVER_DIR", "/LogRover")
INJECTABLE = MODE in ("vuln", "alt_landing", "waf")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE users (id INTEGER, uname TEXT, pword TEXT)")
DB.executemany("INSERT INTO users VALUES (?, ?, ?)",
               [(1, "admin", "L0gR0v3r!"), (2, "analyst", "w3bl0gs")])

TAUTO = re.compile(r"'\s*or\s*'([^']*)'\s*=\s*'([^']*)", re.I)

LOGIN = """<html><head><title>LogRover - Login</title></head>
<body><h2>LogRover</h2>{msg}
<form action="login.asp" method="post">
User Name: <input type="text" name="uname"><br>
Password: <input type="password" name="pword"><br>
<input type="submit" value="Login"></form>{extra}
<p><small>LogRover 2.3.3</small></p></body></html>"""

MOVED = ('<head><title>Object moved</title></head>\n<body><h1>Object Moved</h1>'
         'This object may be found <a HREF="{0}">here</a>.</body>\n')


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

    def _login_page(self, msg=""):
        extra = '<br><a href="index1.asp">Reports</a>' if MODE == "always_index" else ""
        return LOGIN.format(msg=msg, extra=extra)

    def do_GET(self):
        p = urllib.parse.urlsplit(self.path).path
        if p == DIR + "/login.asp":
            self._send(200, self._login_page())
        else:
            self._send(404, "<h1>404 - File or directory not found.</h1>")

    def _rows(self, user, pw):
        if INJECTABLE:
            q = "SELECT id FROM users WHERE uname='%s' AND pword='%s'" % (user, pw)
            try:
                return DB.execute(q).fetchall()
            except sqlite3.Error:
                return []
        return DB.execute("SELECT id FROM users WHERE uname=? AND pword=?",
                          (user, pw)).fetchall()

    def do_POST(self):
        p = urllib.parse.urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p != DIR + "/login.asp":
            return self._send(404, "<h1>404 - File or directory not found.</h1>")
        user = form.get("uname", [""])[0]
        pw = form.get("pword", [""])[0]
        if MODE == "waf":
            for f in (user, pw):
                m = TAUTO.search(f)
                if m and m.group(1) == m.group(2):
                    return self._send(403, "<h1>403 Forbidden</h1>")
        if self._rows(user, pw):
            target = "main.asp" if MODE == "alt_landing" else "index1.asp"
            sid = "%024X" % random.getrandbits(96)
            return self._send(302, MOVED.format(target),
                              headers=[("Location", target),
                                       ("Set-Cookie", "ASPSESSIONIDLOGROVER=" + sid + "; path=/")])
        if MODE == "always_index":
            return self._send(200, self._login_page("<p>Please log in.</p>"))
        self._send(200, self._login_page("<p><b>Invalid Username or Password</b></p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
