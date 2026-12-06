#!/usr/bin/env python3
"""Ocean12 Membership Manager Pro mock (classic ASP, Access database) — default.asp + login.asp.

Product facts (commercial, source not public, vendor gone; NVD CVE-2008-6371, EDB-7254,
EDB-25354, the public reference check):
  - default.asp is the login page: <title>Ocean12 Membership Manager Pro</title> and a
    <form method="post" action="login.asp"> with the Username / Password fields.
  - login.asp concatenates Username into its SQL login query.
  - A good login redirects (Response.Redirect) to main.asp, the members list.
The login query really runs, on an in-memory SQLite table (a broken query = no row).
A good login answers like ASP's Response.Redirect: 302 -> main.asp?UserID=N with the IIS
"Object moved" body; a bad one redirects back to default.asp with an error message.

OCEAN12_MODE:
  vuln          — injectable login, WHERE Username='$u' AND Password='$p'.
  pwfirst       — injectable login, WHERE Password='$p' AND Username='$u' (other order).
  alt_landing   — injectable login whose good login re-renders a page (200, no redirect):
                  only the generic outcome differential can see it (QoD 75).
  waf           — injectable login behind a WAF that answers 403 to an always-true
                  'x'='x condition: must give no finding.
  always_main   — parameterised login that redirects every POST to main.asp (which then
                  bounces anonymous users back), the reference check's FP shape: no finding.
  patched       — parameterised login query.
OCEAN12_DIR: install directory prefix (default "" = web root).
"""
import os
import random
import re
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OCEAN12_MODE", "patched")
DIR = os.environ.get("OCEAN12_DIR", "")
INJECTABLE = MODE in ("vuln", "pwfirst", "alt_landing", "waf")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE Members (UserID INTEGER, Username TEXT, Password TEXT)")
DB.executemany("INSERT INTO Members VALUES (?, ?, ?)",
               [(1, "admin", "0c3an12!"), (2, "jsmith", "m3mb3r")])

TAUTO = re.compile(r"'\s*or\s*'([^']*)'\s*=\s*'([^']*)", re.I)

DEFAULT = """<html><head><title>Ocean12 Membership Manager Pro</title></head>
<body><h2>Membership Manager Pro</h2>{msg}
<form method="post" action="login.asp">
Username: <input type="text" name="Username"><br>
Password: <input type="password" name="Password"><br>
<input type="submit" value="Login"></form>
<p><small>&copy;2005 Ocean12 Technologies. All rights reserved</small></p></body></html>"""

MOVED = ('<head><title>Object moved</title></head>\n<body><h1>Object Moved</h1>'
         'This object may be found <a HREF="{0}">here</a>.</body>\n')

NOT_FOUND = "<h1>404 - File or directory not found.</h1>"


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

    def _redirect(self, target, cookie=False):
        hdrs = [("Location", target)]
        if cookie:
            hdrs.append(("Set-Cookie", "ASPSESSIONIDOCEAN12=%024X; path=/" % random.getrandbits(96)))
        self._send(302, MOVED.format(target), headers=hdrs)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path in (DIR + "/", DIR + "/default.asp"):
            q = urllib.parse.parse_qs(url.query)
            msg = q.get("Error", [""])[0]
            self._send(200, DEFAULT.format(msg="<p><b>%s</b></p>" % msg if msg else ""))
        elif url.path == DIR + "/main.asp":
            # Anonymous visitors are bounced back to the login page.
            self._redirect("default.asp")
        else:
            self._send(404, NOT_FOUND)

    def _rows(self, user, pw):
        if INJECTABLE:
            if MODE == "pwfirst":
                q = "SELECT UserID FROM Members WHERE Password='%s' AND Username='%s'" % (pw, user)
            else:
                q = "SELECT UserID FROM Members WHERE Username='%s' AND Password='%s'" % (user, pw)
            try:
                return DB.execute(q).fetchall()
            except sqlite3.Error:
                return []
        return DB.execute("SELECT UserID FROM Members WHERE Username=? AND Password=?",
                          (user, pw)).fetchall()

    def do_POST(self):
        p = urllib.parse.urlsplit(self.path).path
        n = int(self.headers.get("Content-Length") or 0)
        form = urllib.parse.parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        if p != DIR + "/login.asp":
            return self._send(404, NOT_FOUND)
        user = form.get("Username", [""])[0]
        pw = form.get("Password", [""])[0]
        if MODE == "waf":
            for f in (user, pw):
                for m in TAUTO.finditer(f):
                    if m.group(1) == m.group(2):
                        return self._send(403, "<h1>403 Forbidden</h1>")
        if MODE == "always_main":
            return self._redirect("main.asp")
        rows = self._rows(user, pw)
        if rows:
            if MODE == "alt_landing":
                return self._send(200, "<html><head><title>Members</title></head><body>"
                                       "<h2>Welcome</h2><a href=\"logout.asp\">Logout</a></body></html>")
            return self._redirect("main.asp?UserID=%d" % rows[0][0], cookie=True)
        self._redirect("default.asp?Error=Invalid+Username+or+Password")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
