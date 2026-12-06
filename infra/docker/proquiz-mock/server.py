#!/usr/bin/env python3
"""ProQuiz 1.0 mock — admin/index.php administration login.

Vulnerable code (ProQuiz 1.0 admin/index.php, SourceForge project "proquiz"):
  SELECT * FROM pq_admin WHERE `username` = '$username' AND `password` = '$password'
built from the raw POST fields; a matching row redirects (302, "Location: admin.php"),
otherwise the login page shows "No Admin with such a Username & Password Exist !".
PHP keeps running after header(), so the 302 reply still carries the page body.
The query really runs, on an in-memory SQLite table (a broken query = no row).

PROQUIZ_MODE:
  vuln         — fields concatenated into the query.
  vuln_dropctl — vuln, but a login holding an always-false N=M condition gets no reply
                 (connection closed), to exercise the control-lost branch.
  vuln_notice  — vuln under display_errors=On + output_buffering=0: the notice printed
                 before header() makes it fail ("headers already sent"), so a matching
                 row answers 200 with the session-started message instead of a 302.
  magicquotes  — the vulnerable 1.0 code under magic_quotes_gpc: every quote in the
                 fields arrives escaped, so the injection cannot leave the string.
  anylogin     — (control case) any login redirects to admin.php.
  patched      — hardened install: prepared statement (only madmin / Adm1nPass logs in).
PROQUIZ_DIR: install directory prefix (default "/proquiz"; "" = web root).
"""
import os
import re
import socket
import sqlite3
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PROQUIZ_MODE", "patched")
DIR = os.environ.get("PROQUIZ_DIR", "/proquiz")

DB = sqlite3.connect(":memory:", check_same_thread=False)
DB.execute("CREATE TABLE pq_admin (id INTEGER, username TEXT, password TEXT)")
DB.execute("INSERT INTO pq_admin VALUES (1, 'madmin', 'Adm1nPass')")

FALSE_COND = re.compile(r"' or '?(\d+)'?='?(\d+)'?")

WELCOME = " Welcome to the Admin Panel , New Session Started , Login to Continue..."
REFUSED = ("<font color=red> <b>No Admin with such a Username & Password Exist ! "
           "Please Check The Password & Username </b></font>")

PAGE = """<html>
<head><meta http-equiv="Content-Type" content="text/html; charset=windows-1251">
<title>TRDC's Admin Panel</title></head>
<body><center><table border="0" cellpadding="0" cellspacing="0">
<tr><td colspan="2" align="center"><font style="font:900">Welcome Guest ! </font></td></tr>
<tr><td><form action="{self}" method="post"><table>
<tr><td><font class="bold">Login</font></td></tr>
<tr><td><input type="text" name="username" size="15" maxlength="256"></td></tr>
<tr><td><font class="bold">Password</font></td></tr>
<tr><td><input type="password" name="password" size="15" maxlength="256"></td></tr>
<tr><td><input type="image" src="../images/login_but.jpg"></td></tr>
</table></form></td>
<td><font class="bold" style="color:7F7F7F">Message:</font>{msg}<br></td>
<td>This is the Admin Panel of TRDC.IN . If you have visited this page by mistake then <a href="../index.php" target="_self">click here</a></td></tr>
</table>
<table><tr><td>Copyright &copy; 2008 TRDC. All rights reserved.</td></tr></table>
</center></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Set-Cookie", "PHPSESSID=0123456789abcdef0123456789abcdef; path=/")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _path(self):
        return urllib.parse.urlsplit(self.path).path

    def _page(self, msg):
        return PAGE.format(self=DIR + "/admin/index.php", msg=msg)

    def do_GET(self):
        p = self._path()
        if p in (DIR + "/admin/", DIR + "/admin/index.php"):
            self._send(200, self._page(WELCOME))
        else:
            self._send(404, "<h1>Not Found</h1>")

    def _rows(self, user, pw):
        if MODE == "patched":
            q = "SELECT * FROM pq_admin WHERE `username` = ? AND `password` = ?"
            return DB.execute(q, (user, pw)).fetchall()
        if MODE == "magicquotes":
            # addslashes(): in MySQL \' stays inside the literal; '' is SQLite's equivalent.
            user, pw = user.replace("'", "''"), pw.replace("'", "''")
        q = ("SELECT * FROM pq_admin WHERE `username` = '" + user
             + "' AND `password` = '" + pw + "' ")
        try:
            return DB.execute(q).fetchall()
        except sqlite3.Error:
            return []

    def do_POST(self):
        p = self._path()
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode("latin-1") if n else ""
        if p != DIR + "/admin/index.php":
            self._send(404, "<h1>Not Found</h1>")
            return
        form = urllib.parse.parse_qs(raw, keep_blank_values=True)
        if "username" not in form or "password" not in form:
            self._send(200, self._page(WELCOME))
            return
        user, pw = form["username"][0], form["password"][0]
        if MODE == "vuln_dropctl":
            m = FALSE_COND.search(user) or FALSE_COND.search(pw)
            if m and m.group(1) != m.group(2):
                self.close_connection = True
                try:
                    self.connection.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                return
        notice = ("<br />\n<b>Notice</b>:  Undefined index:  menu in <b>/var/www/proquiz/admin/index.php"
                  "</b> on line <b>7</b><br />\n")
        if MODE == "vuln_notice":
            if self._rows(user, pw):
                warn = ("<br />\n<b>Warning</b>:  Cannot modify header information - headers already sent by "
                        "(output started at /var/www/proquiz/admin/index.php:7) in "
                        "<b>/var/www/proquiz/admin/index.php</b> on line <b>20</b><br />\n")
                self._send(200, notice + warn + self._page(WELCOME))
            else:
                self._send(200, notice + self._page(REFUSED))
            return
        if MODE == "anylogin" or self._rows(user, pw):
            self._send(302, self._page(WELCOME), extra={"Location": "admin.php"})
        else:
            self._send(200, self._page(REFUSED))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
